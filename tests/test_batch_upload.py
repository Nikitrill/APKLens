import io
import os
import tempfile
import sys
import threading
import time
import unittest
from concurrent.futures import CancelledError
from pathlib import Path
from unittest.mock import patch

import jobs
import worker
from decompile import run_tool
from webapp import app
from account_fixture import authenticated_client


class BatchUploadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=self.tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.client = authenticated_client()
        self.project = jobs.create_project('Folder')

    def upload(self, files):
        return self.client.post('/api/jobs/batch', data={
            'project_id': self.project['id'],
            'apks': [(io.BytesIO(content), name) for name, content in files],
        })

    def test_folder_creates_independent_jobs_and_handles_duplicate_basenames(self):
        files = [('folder/a/same.apk', b'one'), ('folder/b/same.APK', b'two'),
                 ('folder/third.apk', b'three'), ('folder/fourth.apk', b'four')]
        response = self.upload(files)
        self.assertEqual(response.status_code, 202, response.json)
        created = response.json['jobs']
        self.assertEqual(len(created), 4)
        self.assertEqual(len({j['id'] for j in created}), 4)
        for item, (name, content) in zip(created, files):
            saved = jobs.get(item['id'])
            self.assertEqual(saved['state'], 'queued')
            self.assertEqual(saved['filename'], name.split('/')[-1])
            self.assertEqual(saved['source_path'], name)
            self.assertEqual((jobs.directory(item['id']) / 'input.apk').read_bytes(), content)
        self.assertEqual(len(jobs.list_project_jobs(self.project['id'])), 4)
        self.assertEqual(jobs.claim()['id'], created[0]['id'])

    def test_batch_limits_count_actual_bytes_and_roll_back(self):
        with patch('webapp.BATCH_UPLOAD_LIMIT', 5):
            response = self.upload([('one.apk', b'123'), ('two.apk', b'456')])
        self.assertEqual(response.status_code, 413)
        self.assertEqual(jobs.list_project_jobs(self.project['id']), [])
        self.assertFalse(any(p.name.isalnum() and len(p.name) == 32 for p in Path(self.tmp.name).iterdir()))

    def test_exact_limit_accepted(self):
        with patch('webapp.BATCH_UPLOAD_LIMIT', 6):
            response = self.upload([('one.apk', b'123'), ('two.apk', b'456')])
        self.assertEqual(response.status_code, 202)

    def test_invalid_file_rejects_whole_batch(self):
        for name, content in [('empty.apk', b''), ('note.txt', b'note'), ('../bad.apk', b'apk')]:
            with self.subTest(name=name):
                self.assertEqual(self.upload([('good.apk', b'apk'), (name, content)]).status_code, 400)
                self.assertEqual(jobs.list_project_jobs(self.project['id']), [])

    def test_per_file_limit_preserved(self):
        with patch('webapp.UPLOAD_LIMIT', 2):
            self.assertEqual(self.upload([('large.apk', b'123')]).status_code, 413)
        self.assertFalse(jobs.list_project_jobs(self.project['id']))

    def test_project_required_and_disk_space_checked(self):
        self.project['id'] = 'missing'
        self.assertEqual(self.upload([('test.apk', b'apk')]).status_code, 404)
        with patch('webapp.shutil.disk_usage') as disk:
            disk.return_value.free = 0
            self.assertEqual(self.upload([('test.apk', b'apk')]).status_code, 507)

    def test_failed_copy_leaves_no_jobs(self):
        with patch('webapp.shutil.copyfileobj', side_effect=OSError('disk full')):
            with self.assertLogs(level='ERROR'):
                response = self.upload([('one.apk', b'apk'), ('two.apk', b'apk')])
        self.assertEqual(response.status_code, 500)
        self.assertFalse(jobs.list_project_jobs(self.project['id']))


class DeleteJobTests(unittest.TestCase):
    setUp = BatchUploadTests.setUp

    def test_delete_history_archive_and_preserve_neighbour(self):
        first = jobs.create('first.apk', self.project['id'])
        second = jobs.create('second.apk', self.project['id'])
        jobs.update(first['id'], state='completed', report={'security': 'saved'})
        path = jobs.directory(first['id'])
        (path / 'code.zip').write_bytes(b'zip')
        response = self.client.delete('/api/jobs/' + first['id'])
        self.assertEqual(response.status_code, 200)
        self.assertFalse(path.exists())
        self.assertIsNone(jobs.get(first['id']))
        self.assertEqual(self.client.get('/api/jobs/' + first['id']).status_code, 404)
        self.assertEqual(self.client.get('/api/jobs/' + first['id'] + '/download').status_code, 404)
        self.assertEqual([j['id'] for j in jobs.list_project_jobs(self.project['id'])], [second['id']])
        jobs.list_projects()
        self.assertIsNone(jobs.project_for_job(first['id']))

    def test_delete_queued_never_claimed(self):
        job = jobs.create('queued.apk', self.project['id'])
        jobs.update(job['id'], state='queued')
        self.assertEqual(self.client.delete('/api/jobs/' + job['id']).status_code, 200)
        self.assertIsNone(jobs.claim())
        self.assertFalse(jobs.directory(job['id']).exists())

    def test_delete_running_requests_cancellation_without_recreating_history(self):
        job = jobs.create('running.apk', self.project['id'])
        jobs.update(job['id'], state='queued')
        jobs.claim()
        self.assertEqual(self.client.delete('/api/jobs/' + job['id']).status_code, 200)
        self.assertIsNone(jobs.get(job['id']))
        self.assertTrue((jobs.directory(job['id']) / '.cancelled').exists())
        with self.assertRaises(jobs.JobDeleted):
            jobs.update(job['id'], state='completed')
        jobs.recover()
        self.assertFalse(jobs.directory(job['id']).exists())

    def test_delete_missing(self):
        self.assertEqual(self.client.delete('/api/jobs/not-an-id').status_code, 404)

    def test_running_tool_is_terminated_and_worker_can_continue(self):
        job = jobs.create('running.apk', self.project['id'])
        work = jobs.directory(job['id'])
        jobs.update(job['id'], state='queued')
        claimed = jobs.claim()
        result = {}
        def run():
            try:
                run_tool([sys.executable, '-c', 'import time; print("started", flush=True); time.sleep(60)'],
                         work / 'log', work, float('inf'))
            except CancelledError:
                result['cancelled'] = True
        thread = threading.Thread(target=run)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if (work / 'log').exists() and 'started' in (work / 'log').read_text():
                    break
                time.sleep(.02)
            else:
                self.fail('Tool did not start')
            self.assertEqual(self.client.delete('/api/jobs/' + job['id']).status_code, 200)
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.assertTrue(result.get('cancelled'))
            with patch('worker.detect_apk', side_effect=CancelledError):
                worker.process(claimed)
            self.assertFalse(work.exists())
            next_job = jobs.create('next.apk', self.project['id'])
            jobs.update(next_job['id'], state='queued')
            self.assertEqual(jobs.claim()['id'], next_job['id'])
        finally:
            (work / '.cancelled').touch() if work.exists() else None
            thread.join(timeout=5)

    def test_worker_deleted_during_progress_does_not_restore_report(self):
        job = jobs.create('running.apk', self.project['id'])
        work = jobs.directory(job['id'])
        (work / 'input.apk').write_bytes(b'apk')
        jobs.update(job['id'], state='queued')
        def decompile(apk, report, directory, progress):
            jobs.delete_job(job['id'])
            progress('Завершено', [])
            self.fail('Deleted job continued')
        with patch('worker.detect_apk', return_value={}), patch('worker.decompile', side_effect=decompile):
            worker.process(jobs.claim())
        self.assertIsNone(jobs.get(job['id']))
        self.assertFalse(work.exists())
