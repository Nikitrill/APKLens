import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

import jobs
import worker
from webapp import app
from account_fixture import authenticated_client


def archive(entries):
    stream = io.BytesIO()
    with ZipFile(stream, 'w') as z:
        for name, data in entries:
            z.writestr(name, data)
    stream.seek(0)
    return stream


def apk(extra=()):
    return archive([('AndroidManifest.xml', '<manifest/>'), *extra]).getvalue()


class XapkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=self.tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.client = authenticated_client()
        self.project = jobs.create_project('XAPK')

    def upload(self, entries, name='app.XAPK'):
        return self.client.post('/api/jobs', data={
            'apk': (archive(entries), name), 'project_id': self.project['id']})

    def test_every_split_runs_original_pipeline_and_keeps_original_bytes(self):
        base = apk([('assets/config.js', 'const app = 1;')])
        split = apk([('lib/arm64-v8a/libflutter.so', b'\x7fELF'),
                     ('lib/arm64-v8a/libapp.so', b'\x7fELF')])
        response = self.upload([('base.apk', base), ('splits/config.arm64.apk', split),
                                ('Android/obb/main.obb', b'data'), ('manifest.json', '{}')])
        self.assertEqual(response.status_code, 202, response.json)
        self.assertEqual(len(response.json['jobs']), 2)
        self.assertEqual(response.json['id'], response.json['jobs'][0]['id'])
        for item, original in zip(response.json['jobs'], (base, split)):
            self.assertEqual((jobs.directory(item['id']) / 'input.apk').read_bytes(), original)
        with patch('decompile.run_tool', return_value=('unavailable', None)):
            while job := jobs.claim():
                worker.process(job)
        reports = [jobs.get(j['id'])['report'] for j in response.json['jobs']]
        self.assertEqual(reports[1]['frameworks'][0]['name'], 'Flutter')
        for item, report in zip(response.json['jobs'], reports):
            self.assertEqual(report['container']['filename'], 'app.XAPK')
            self.assertEqual(report['container']['apk_count'], 2)
            self.assertEqual(report['container']['ignored_files'], 2)
            self.assertEqual([e['id'] for e in report['security']['engines']],
                             ['mobsf', 'apkleaks', 'drozer', 'semgrep', 'mariana'])
            with ZipFile(jobs.directory(item['id']) / 'code.zip') as z:
                self.assertIn('apk-code/report.json', z.namelist())
            self.assertEqual([p.name for p in jobs.directory(item['id']).iterdir()], ['code.zip'])

    def test_mixed_folder_expands_xapk(self):
        response = self.client.post('/api/jobs/batch', data={
            'project_id': self.project['id'], 'apks': [
                (io.BytesIO(apk()), 'folder/one.apk'),
                (archive([('base.apk', apk()), ('split.apk', apk())]), 'folder/two.xapk')]})
        self.assertEqual(response.status_code, 202, response.json)
        self.assertEqual(len(response.json['jobs']), 3)
        self.assertEqual(response.json['jobs'][1]['source_path'], 'folder/two.xapk/base.apk')

    def test_invalid_archives_never_publish_partial_jobs(self):
        link = ZipInfo('link.apk')
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        cases = [[], [('notes.txt', 'no apk')], [('../escape.apk', apk())],
                 [('a.apk', b'broken')], [('a.apk', archive([('no-manifest', '')]).getvalue())],
                 [('a.apk', apk()), ('b.apk', b'broken')], [(link, 'target')],
                 [('a.apk', apk()), ('./a.apk', apk())]]
        for entries in cases:
            with self.subTest(entries=[str(e[0]) for e in entries]):
                response = self.upload(entries)
                self.assertEqual(response.status_code, 422, response.json)
                self.assertEqual(jobs.list_project_jobs(self.project['id']), [])

    def test_preview_detects_each_apk(self):
        response = self.client.post('/api/analyze', data={'apk': (
            archive([('base.apk', apk()), ('split.apk', apk([('assets/www/cordova.js', 'code')]))]), 'app.xapk')})
        self.assertEqual(response.status_code, 200, response.json)
        self.assertEqual(len(response.json['packages']), 2)
        self.assertEqual(response.json['packages'][1]['frameworks'][0]['name'], 'Cordova')

    def test_queue_limit_is_atomic_after_expansion(self):
        with patch('jobs.MAX_PENDING_JOBS', 1):
            response = self.upload([('base.apk', apk()), ('split.apk', apk())])
        self.assertIn(response.status_code, (409, 429))
        self.assertEqual(jobs.list_project_jobs(self.project['id']), [])

    def test_expansion_limits_and_cleanup(self):
        for setting, limit in [('MAX_MEMBER', 8), ('MAX_EXPANDED', 8), ('MAX_ENTRIES', 1), ('MAX_PACKAGES', 1)]:
            with self.subTest(setting=setting), patch('package_upload.' + setting, limit):
                response = self.upload([('base.apk', apk()), ('split.apk', apk())])
                self.assertEqual(response.status_code, 422, response.json)
                self.assertFalse(jobs.list_project_jobs(self.project['id']))
                self.assertFalse(list(Path(self.tmp.name).glob('xapk-*')))

    def test_bad_xapk_in_mixed_folder_is_atomic(self):
        response = self.client.post('/api/jobs/batch', data={
            'project_id': self.project['id'], 'apks': [
                (io.BytesIO(apk()), 'good.apk'), (io.BytesIO(b'bad'), 'bad.xapk')]})
        self.assertEqual(response.status_code, 422)
        self.assertFalse(jobs.list_project_jobs(self.project['id']))

    def test_single_xapk_without_project_remains_supported(self):
        response = self.client.post('/api/jobs', data={'apk': (archive([('base.apk', apk())]), 'app.xapk')})
        self.assertEqual(response.status_code, 202, response.json)
        self.assertEqual(jobs.get(response.json['id'])['filename'], 'base.apk')

    def test_aggregate_expansion_budget_is_enforced(self):
        package = apk()
        # Stored input XAPK is larger than the APK; test the unpacking boundary directly.
        from package_upload import prepare
        from detector import DetectionError
        source = Path(self.tmp.name) / 'input.xapk'
        source.write_bytes(archive([('base.apk', package)]).getvalue())
        with self.assertRaises(DetectionError):
            prepare(source, 'input.xapk', Path(self.tmp.name) / 'extracted', max_bytes=len(package) - 1)
        self.assertFalse((Path(self.tmp.name) / 'extracted').exists())
