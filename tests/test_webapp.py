import tempfile
import os
import io
import unittest
from unittest.mock import patch
from zipfile import ZipFile
from webapp import app
from account_fixture import authenticated_client
from detector import detect_apk


class WebTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, DATA_DIR=temp.name)
        env.start()
        self.addCleanup(env.stop)
        self.client = authenticated_client()

    def apk(self):
        stream = io.BytesIO()
        with ZipFile(stream, 'w') as archive:
            archive.writestr('AndroidManifest.xml', b'fixture')
            archive.writestr('lib/arm64-v8a/libflutter.so', b'\x7fELF')
            archive.writestr('lib/arm64-v8a/libapp.so', b'\x7fELF')
        stream.seek(0)
        return stream

    def test_upload_report_and_cleanup(self):
        paths = []
        def analyze(path):
            paths.append(path)
            return detect_apk(path)
        with patch('webapp.detect_apk', side_effect=analyze):
            response = self.client.post('/api/analyze', data={'apk': (self.apk(), '../../тест.apk')})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['apk'], 'тест.apk')
        self.assertEqual(response.json['frameworks'][0]['name'], 'Flutter')
        self.assertIn('Dart', [x['name'] for x in response.json['languages']])
        self.assertTrue(all(not p.parent.exists() for p in paths))

    def test_bad_upload(self):
        response = self.client.post('/api/analyze', data={'apk': (io.BytesIO(b'bad'), 'bad.apk')})
        self.assertEqual(response.status_code, 422)
        self.assertIn('error', response.json)

    def test_missing_upload(self):
        self.assertEqual(self.client.post('/api/analyze').status_code, 400)

    def test_wrong_extension(self):
        self.assertEqual(self.client.post('/api/analyze', data={'apk': (self.apk(), 'app.zip')}).status_code, 400)

    def test_limit(self):
        with patch('webapp.UPLOAD_LIMIT', 4):
            response = self.client.post('/api/analyze', data={'apk': (self.apk(), 'app.apk')})
        self.assertEqual(response.status_code, 413)

    def test_request_limit(self):
        with patch.dict(app.config, MAX_CONTENT_LENGTH=4):
            response = self.client.post('/api/analyze', data={'apk': (self.apk(), 'app.apk')})
        self.assertEqual(response.status_code, 413)

    def test_ui_and_health(self):
        with self.client.get('/') as response:
            self.assertEqual(response.status_code, 200)
            self.assertIn("script-src 'self'", response.headers['Content-Security-Policy'])
        with self.client.get('/static/app.js') as response:
            self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get('/api/health').json['status'], 'ok')


if __name__ == '__main__':
    unittest.main()
