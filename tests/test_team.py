import os
import tempfile
import unittest
from unittest.mock import patch

from account_fixture import authenticated_client
from webapp import app
import jobs


class TeamTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=tmp.name)
        env.start()
        self.addCleanup(env.stop)

    def test_notes_and_file_authorship(self):
        one = authenticated_client()
        two = authenticated_client('m.deniev')
        project = jobs.create_project('shared')['id']
        endpoint = f'/api/projects/{project}/notes'
        guest = app.test_client()
        self.assertEqual(guest.get(endpoint).status_code, 401)
        self.assertEqual(guest.get('/').status_code, 302)
        self.assertEqual(guest.post('/login', data=dict(login='m.deniev', password='wrong')).status_code, 401)
        self.assertEqual(one.post(endpoint, json={'text':'Hello', 'login':'i.eremenko'}).status_code, 201)
        with patch('collaboration_api.LIMIT', 3):
            self.assertEqual(two.post(endpoint+'?filename=file',data=b'1234').status_code, 413)
            attachment = two.post(endpoint+'?filename=file',data=b'123').json['id']
        notes = two.get(endpoint).json['notes']
        self.assertEqual([n['author'] for n in notes], ['Nikita Peretyagin','Майер Дениев'])
        url = endpoint+'/'+attachment+'/download'
        with one.get(url) as response:
            self.assertEqual(response.data,b'123')
        self.assertEqual(guest.get(url).status_code,401)
        cookie = one.get_cookie('apk_session')
        one.post('/api/logout')
        one.set_cookie(cookie.key,cookie.value)
        self.assertEqual(one.get(url).status_code,401)
        two.delete('/api/projects/'+project)
        self.assertFalse((jobs.root()/'attachments'/project).exists())
        self.assertEqual(two.get(url).status_code,404)

    def test_grouped_note_edit_delete_and_failed_batch(self):
        from io import BytesIO
        client = authenticated_client()
        project = jobs.create_project('Notes')['id']
        endpoint = f'/api/projects/{project}/notes'
        def upload():
            return client.post(endpoint, data={'text':'draft', 'files':[
                (BytesIO(b'a'), 'first.txt'), (BytesIO(b'bb'), 'second.txt')]})
        with patch('collaboration_api.LIMIT', 1):
            self.assertEqual(upload().status_code, 413)
        self.assertEqual(client.get(endpoint).json['notes'], [])
        self.assertEqual(upload().status_code, 201)
        note, = client.get(endpoint).json['notes']
        self.assertEqual([f['filename'] for f in note['files']], ['first.txt','second.txt'])
        url = endpoint+'/'+note['id']
        two = authenticated_client('m.deniev')
        self.assertEqual(two.patch(url, json={'text':'edited'}).status_code,200)
        edited, = client.get(endpoint).json['notes']
        self.assertEqual((edited['text'],edited['login']), ('edited','n.peretyagin'))
        for file in edited['files']:
            with client.get(endpoint+'/'+file['id']+'/download') as response:
                self.assertEqual(response.status_code,200)
        self.assertEqual(two.delete(url).status_code,200)
        self.assertFalse(client.get(endpoint).json['notes'])
        self.assertFalse(list((jobs.root()/'attachments'/project).iterdir()))
