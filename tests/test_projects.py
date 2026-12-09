import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import jobs
from webapp import app
from account_fixture import authenticated_client


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.temp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=self.temp.name)
        env.start()
        self.addCleanup(env.stop)
        self.client = authenticated_client()

    def test_create_rename_and_persist(self):
        response = self.client.post('/api/projects', json={'name': '  Банк  '})
        self.assertEqual(response.status_code, 201)
        project = response.json
        self.assertEqual(project['name'], 'Банк')
        self.client.patch('/api/projects/' + project['id'], json={'name': 'Банк Android'})
        other_client = authenticated_client()
        self.assertEqual(other_client.get('/api/projects').json['projects'][0]['name'], 'Банк Android')

    def test_validation(self):
        for value in [None, '', '  ', 'x' * 81, 42, [], {}]:
            self.assertEqual(self.client.post('/api/projects', json={'name': value}).status_code, 400)
        self.assertEqual(self.client.patch('/api/projects/missing', json={'name': 'test'}).status_code, 404)
        self.assertEqual(self.client.patch('/api/profile', json={}).status_code, 405)

    def test_profile_matches_current_user(self):
        self.assertEqual(self.client.get('/api/profile').json['name'], 'Nikita Peretyagin')
        other = authenticated_client('m.deniev')
        self.assertEqual(other.get('/api/profile').json['name'], 'Майер Дениев')

    def test_projects_isolate_jobs(self):
        first = jobs.create_project('One')
        second = jobs.create_project('Two')
        job = jobs.create('one.apk', first['id'])
        self.assertEqual(jobs.get(job['id'])['project_id'], first['id'])
        self.assertEqual(len(jobs.list_project_jobs(first['id'])), 1)
        self.assertEqual(jobs.list_project_jobs(second['id']), [])
        with self.assertRaises(ValueError):
            jobs.create('bad.apk', 'missing')
        self.assertEqual(self.client.get('/api/projects/' + first['id']).json['jobs'][0]['filename'], 'one.apk')

    def test_delete_project_removes_history_and_archive(self):
        project = jobs.create_project('Удаляемый проект')
        job = jobs.create('sample.apk', project['id'])
        jobs.update(job['id'], state='completed')
        folder = jobs.directory(job['id'])
        (folder / 'code.zip').write_bytes(b'archive')
        response = self.client.delete('/api/projects/' + project['id'])
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(jobs.get_project(project['id']))
        self.assertIsNone(jobs.get(job['id']))
        self.assertFalse(folder.exists())
        self.assertEqual(self.client.get('/api/projects/' + project['id']).status_code, 404)

    def test_uploaded_job_bound_to_project(self):
        p = jobs.create_project('Android')
        data = io.BytesIO()
        with ZipFile(data, 'w') as z:
            z.writestr('AndroidManifest.xml', b'<manifest/>')
        data.seek(0)
        response = self.client.post('/api/jobs', data={'project_id': p['id'], 'apk': (data, 'test.apk')})
        self.assertEqual(response.status_code, 202)
        self.assertEqual(jobs.list_project_jobs(p['id'])[0]['id'], response.json['id'])
        bad = self.client.post('/api/jobs', data={'project_id': 'missing', 'apk': (io.BytesIO(b'bad'), 'test.apk')})
        self.assertEqual(bad.status_code, 404)

    def test_upgrade_legacy_database(self):
        env = patch.dict(os.environ, DATA_DIR=str(Path(self.temp.name) / 'legacy'))
        env.start()
        self.addCleanup(env.stop)
        db = sqlite3.connect(jobs.root() / 'jobs.sqlite')
        db.execute('CREATE TABLE jobs (id TEXT PRIMARY KEY, created REAL, updated REAL, state TEXT, payload TEXT)')
        payload = {'id': 'a' * 32, 'filename': 'old.apk', 'state': 'completed'}
        db.execute('INSERT INTO jobs VALUES (?,1,1,?,?)', (payload['id'], payload['state'], json.dumps(payload)))
        db.commit()
        db.close()
        projects = jobs.list_projects()
        self.assertEqual(len(projects), 1)
        self.assertEqual(projects[0]['name'], 'Ранее загруженные APK')
        self.assertEqual(jobs.list_project_jobs(projects[0]['id'])[0]['filename'], 'old.apk')
        self.assertEqual(len(jobs.list_projects()), 1)
        self.assertEqual(jobs.get(payload['id']), payload)

    def test_old_reports_and_archives_are_retained(self):
        p = jobs.create_project('Keep me')
        job = jobs.create('gone.apk', p['id'])
        jobs.update(job['id'], state='completed', report={'technologies': ['Java']})
        folder = jobs.directory(job['id'])
        folder.mkdir(exist_ok=True)
        (folder / 'code.zip').write_bytes(b'archive')
        with jobs.database() as db:
            db.execute('UPDATE jobs SET updated=0 WHERE id=?', (job['id'],))
        jobs.cleanup()
        self.assertEqual(jobs.get_project(p['id'])['name'], 'Keep me')
        self.assertEqual(len(jobs.list_project_jobs(p['id'])), 1)
        self.assertEqual(jobs.get(job['id'])['report'], {'technologies': ['Java']})
        self.assertEqual((folder / 'code.zip').read_bytes(), b'archive')
        with self.client.get('/api/jobs/' + job['id'] + '/download') as response:
            self.assertEqual(response.status_code, 200)

    def test_active_project_cannot_be_deleted(self):
        for state in ('uploading', 'queued', 'running'):
            with self.subTest(state=state):
                project = jobs.create_project(state)
                job = jobs.create('active.apk', project['id'])
                jobs.update(job['id'], state=state)
                apk = jobs.directory(job['id']) / 'input.apk'
                apk.write_bytes(b'preserve')
                response = self.client.delete('/api/projects/' + project['id'])
                self.assertEqual(response.status_code, 409)
                self.assertTrue(response.json['error'])
                self.assertIsNotNone(jobs.get_project(project['id']))
                self.assertEqual(jobs.get(job['id'])['state'], state)
                self.assertEqual(apk.read_bytes(), b'preserve')
                jobs.update(job['id'], state='failed')
                self.assertEqual(self.client.delete('/api/projects/' + project['id']).status_code, 200)
