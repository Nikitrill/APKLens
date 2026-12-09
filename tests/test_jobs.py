import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

import jobs
import worker
from decompile import safe_extract, decompile, run_tool
from webapp import app
from account_fixture import authenticated_client


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        env = patch.dict(os.environ, DATA_DIR=str(self.root / 'data'), BLUTTER_CACHE=str(self.root / 'cache'))
        env.start()
        self.addCleanup(env.stop)
        self.client = authenticated_client()

    def payload(self, files=None):
        result = io.BytesIO()
        with ZipFile(result, 'w') as archive:
            for name, data in {'AndroidManifest.xml': b'<manifest/>', **(files or {})}.items():
                archive.writestr(name, data)
        result.seek(0)
        return result

    def submit(self, files=None):
        response = self.client.post('/api/jobs', data={'apk': (self.payload(files), 'test.apk')})
        self.assertEqual(response.status_code, 202)
        return response.json['id']

    def test_queue_claim_once_and_incomplete_download(self):
        job_id = self.submit()
        self.assertEqual(jobs.claim()['id'], job_id)
        self.assertIsNone(jobs.claim())
        self.assertEqual(self.client.get(f'/api/jobs/{job_id}/download').status_code, 409)

    def test_queue_capacity(self):
        with patch('jobs.MAX_PENDING_JOBS', 3):
            for _ in range(3):
                jobs.create('test.apk')
            with self.assertRaises(ValueError):
                jobs.create('extra.apk')

    def test_source_link_reads_archive_as_inert_text(self):
        job_id = self.submit()
        with ZipFile(jobs.directory(job_id) / 'code.zip', 'w') as archive:
            archive.writestr('apk-code/java/sources/com/demo/A&B.java', '<script>alert(1)</script>')
        jobs.update(job_id, state='completed')
        endpoint = f'/api/jobs/{job_id}/source'
        response = self.client.get(endpoint, query_string={'path': 'com/demo/A&B.java'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'text/plain')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(response.data, b'<script>alert(1)</script>')
        response = self.client.get(endpoint, query_string={'scope': 'output', 'path': 'java/sources/com/demo/A&B.java'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b'<script>alert(1)</script>')
        self.assertEqual(self.client.get(endpoint, query_string={'scope': 'output', 'path': 'security/semgrep.json'}).status_code, 400)
        for path in ('../report.json', '/etc/passwd', 'com/../A.java', 'com\\A.java'):
            self.assertEqual(self.client.get(endpoint, query_string={'path': path}).status_code, 400)
        self.assertEqual(self.client.get(endpoint, query_string={'path': 'absent.java'}).status_code, 404)

    def test_traversal_rejected(self):
        apk = self.root / 'bad.apk'
        apk.write_bytes(self.payload({'../outside': b'x'}).getvalue())
        with self.assertRaises(ValueError):
            safe_extract(apk, self.root / 'out')
        self.assertFalse((self.root / 'outside').exists())

    def test_symlink_rejected(self):
        apk = self.root / 'link.apk'
        with ZipFile(apk, 'w') as z:
            entry = ZipInfo('link')
            entry.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(entry, '/etc/passwd')
        with self.assertRaises(ValueError):
            safe_extract(apk, self.root / 'out')

    def test_expansion_limit(self):
        apk = self.root / 'big.apk'
        apk.write_bytes(self.payload().getvalue())
        with patch('decompile.MAX_EXPANDED', 1), self.assertRaises(ValueError):
            safe_extract(apk, self.root / 'out')

    def test_partial_result_download_contains_report_and_payload(self):
        job_id = self.submit({'assets/site.js': b'function answer(){return 42;}'})
        with patch('decompile.run_tool', return_value=('unavailable', None)):
            worker.process(jobs.claim())
        result = jobs.get(job_id)
        self.assertEqual(result['state'], 'partial')
        self.assertFalse((jobs.directory(job_id) / 'input.apk').exists())
        with self.client.get(result['download_url']) as response:
            self.assertEqual(response.status_code, 200)
            with ZipFile(io.BytesIO(response.data)) as archive:
                self.assertIn('apk-code/report.json', archive.namelist())
                self.assertEqual(archive.read('apk-code/payload/assets/site.js'), b'function answer(){return 42;}')

    def test_worker_failure_is_visible(self):
        job_id = self.submit({'../escape': b'x'})
        with self.assertLogs(level='ERROR'):
            worker.process(jobs.claim())
        self.assertEqual(jobs.get(job_id)['state'], 'failed')
        self.assertFalse((jobs.directory(job_id) / 'input.apk').exists())

    def test_security_report_survives_cleanup_and_is_in_download(self):
        job_id = self.submit({'assets/config.js': b'const endpoint = "https://api.example.org/v1";'})
        def tools(argv, *args, **kwargs):
            if '-d' in argv and '-jar' not in argv:
                output = Path(argv[argv.index('-d') + 1]) / 'resources'
                output.mkdir(parents=True)
                (output / 'config.js').write_text('const endpoint = "https://api.example.org/v1";')
                return 'success', 0
            return 'unavailable', None
        original_json = '{ "package_name": "test.example", "unchanged": [null, false, 1] }'
        native = dict(id='mobsf',name='MobSF',format='mobsf-native-v1',version='4.5.4',status='completed',
                      findings=[],checks=[],summary={},limitations=[],report=json.loads(original_json),raw_json=original_json)
        semgrep_json = '{ "version": "1.178.0", "results": [], "errors": [] }'
        semgrep = dict(id='semgrep',name='Semgrep',format='semgrep-native-v1',status='completed',
                       findings=[], checks=[], summary={}, limitations=[], report=json.loads(semgrep_json), raw_json=semgrep_json)
        with patch('decompile.run_tool', side_effect=tools), patch('security_scan.engine.mobsf_native.scan', return_value=native), patch('security_scan.engine.semgrep_native.scan', return_value=semgrep):
            worker.process(jobs.claim())
        result = self.client.get(f'/api/jobs/{job_id}').json
        self.assertIn('security', result['report'])
        engines = result['report']['security']['engines']
        self.assertEqual([e['id'] for e in engines], ['mobsf', 'apkleaks', 'drozer', 'semgrep', 'mariana'])
        self.assertTrue(next(e for e in engines if e['id'] == 'apkleaks')['findings'])
        with ZipFile(jobs.directory(job_id) / 'code.zip') as archive:
            self.assertEqual(archive.read('apk-code/security/mobsf-original.json').decode(), original_json)
            self.assertEqual(archive.read('apk-code/security/semgrep-original.json').decode(), semgrep_json)
            self.assertIn('apk-code/security/semgrep-android-secrets.yaml', archive.namelist())
            saved = json.loads(archive.read('apk-code/security/apkleaks.json'))
            self.assertEqual(saved, next(e for e in engines if e['id'] == 'apkleaks'))
            self.assertEqual(json.loads(archive.read('apk-code/security/apkleaks-results.json'))['results'], saved['results'])
            self.assertEqual(archive.read('apk-code/security/apkleaks.txt').decode(), saved['console'])
            self.assertNotIn('apk-code/security/mastg.json', archive.namelist())
            self.assertNotIn('apk-code/security/qark.json', archive.namelist())
            self.assertEqual(json.loads(archive.read('apk-code/report.json'))['security'], result['report']['security'])
        self.assertEqual([p.name for p in jobs.directory(job_id).iterdir()], ['code.zip'])

    def test_scanner_failure_keeps_code_archive_and_reports_failure(self):
        job_id = self.submit({'assets/site.js': b'console.log(42);'})
        with patch('decompile.run_tool', return_value=('unavailable', None)), \
                patch('decompile.scan_security', side_effect=RuntimeError('test failure')), \
                self.assertLogs(level='ERROR'):
            worker.process(jobs.claim())
        result = jobs.get(job_id)
        self.assertEqual(result['state'], 'partial')
        self.assertTrue(all(e['status'] == 'failed' for e in result['report']['security']['engines']))
        self.assertTrue((jobs.directory(job_id) / 'code.zip').exists())

    def test_flutter_uses_blutter_not_ghidra(self):
        job_id = self.submit({'lib/arm64-v8a/libapp.so': b'\x7fELF', 'lib/arm64-v8a/libflutter.so': b'\x7fELF'})
        commands = []
        def fake(argv, log, cwd, deadline, timeout):
            commands.append([str(v) for v in argv])
            return 'failed', 1
        with patch('decompile.run_tool', side_effect=fake):
            worker.process(jobs.claim())
        self.assertTrue(any('blutter.py' in ' '.join(x) for x in commands))
        self.assertFalse(any('analyzeHeadless' in ' '.join(x) for x in commands))
        self.assertEqual(jobs.get(job_id)['state'], 'partial')

    def test_timeout(self):
        import sys
        status, _ = run_tool([sys.executable, '-c', 'import time; time.sleep(20)'],
                             self.root / 'log', self.root, float('inf'), timeout=0.05)
        self.assertEqual(status, 'timeout')

    def test_invalid_id(self):
        self.assertEqual(self.client.get('/api/jobs/not-a-job').status_code, 404)

    def test_recovery_and_retention(self):
        job_id = self.submit()
        jobs.claim()
        jobs.recover()
        self.assertEqual(jobs.get(job_id)['state'], 'failed')
        with jobs.database() as db:
            db.execute('UPDATE jobs SET updated=0 WHERE id=?', (job_id,))
        jobs.cleanup()
        self.assertEqual(jobs.get(job_id)['state'], 'failed')

    def test_project_deleted_after_completion_does_not_crash_worker(self):
        project = jobs.create_project('Completed during cleanup')
        job = jobs.create('test.apk', project['id'])
        (jobs.directory(job['id']) / 'input.apk').write_bytes(self.payload().getvalue())
        jobs.update(job['id'], state='queued')
        real_update = jobs.update
        def delete_on_completion(job_id, **values):
            result = real_update(job_id, **values)
            if values.get('state') in ('completed', 'partial'):
                jobs.delete_project(project['id'])
            return result
        with patch('decompile.run_tool', return_value=('unavailable', None)), patch('worker.jobs.update', side_effect=delete_on_completion):
            try:
                worker.process(jobs.claim())
            except FileNotFoundError as exc:
                self.fail(f'Worker crashed after completed project was deleted: {exc}')
        self.assertIsNone(jobs.get(job['id']))
        self.assertFalse(jobs.directory(job['id']).exists())
        next_job = self.submit()
        with patch('decompile.run_tool', return_value=('unavailable', None)):
            worker.process(jobs.claim())
        self.assertEqual(jobs.get(next_job)['state'], 'partial')
