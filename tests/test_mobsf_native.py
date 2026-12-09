import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests
from security_scan import mobsf_native


class MobSFNativeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.apk = Path(self.tmp.name) / 'input.apk'
        self.apk.write_bytes(b'fixture APK bytes')
        self.hash = hashlib.md5(self.apk.read_bytes()).hexdigest()
        self.report = {'md5': self.hash, 'package_name': 'example.app',
                       'code_analysis': {'findings': {'rule': {'metadata': {'severity': 'high'}, 'files': {'A.java': '4'}}}},
                       'appsec': {'security_score': 73}, 'extra_original_field': [False, None, 4]}
        self.raw = json.dumps(self.report, ensure_ascii=False, indent=3)
        env = patch.dict(os.environ, MOBSF_URL='http://mobsf:8000', MOBSF_API_KEY='test-key')
        env.start()
        self.addCleanup(env.stop)

    def response(self, value, raw=None):
        response = Mock()
        response.json.return_value = value
        response.text = raw or json.dumps(value)
        return response

    def test_original_report_and_raw_bytes_preserved(self):
        with patch('security_scan.mobsf_native.requests.Session') as factory:
            session = factory.return_value.__enter__.return_value
            session.post.side_effect = [self.response({'hash': self.hash}), self.response({}),
                                        self.response(self.report, self.raw), self.response({'deleted': 'yes'})]
            result = mobsf_native.scan(self.apk, 'Приложение.apk')
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['report'], self.report)
        self.assertEqual(result['raw_json'], self.raw)
        self.assertEqual([call.args[0].split('/')[-1] for call in session.post.call_args_list],
                         ['upload', 'scan', 'report_json', 'delete_scan'])
        body = session.post.call_args_list[0].kwargs['data']
        payload = b''.join(body)
        self.assertEqual(len(payload), len(body))
        self.assertIn(self.apk.read_bytes(), payload)
        self.assertIn('Приложение.apk'.encode(), payload)

    def test_unavailable_is_failed_never_heuristic_fallback(self):
        with patch('security_scan.mobsf_native.requests.Session') as factory:
            factory.return_value.__enter__.return_value.post.side_effect = requests.ConnectionError()
            result = mobsf_native.scan(self.apk)
        self.assertEqual(result['status'], 'failed')
        self.assertIsNone(result['report'])
        self.assertFalse(result['findings'])

    def test_wrong_apk_report_is_rejected_and_upload_cleaned(self):
        with patch('security_scan.mobsf_native.requests.Session') as factory:
            session = factory.return_value.__enter__.return_value
            session.post.side_effect = [self.response({'hash': self.hash}), self.response({}),
                                        self.response({**self.report, 'md5': '0' * 32}), self.response({})]
            result = mobsf_native.scan(self.apk)
        self.assertEqual(result['status'], 'failed')
        self.assertTrue(session.post.call_args.args[0].endswith('/delete_scan'))

    def test_missing_configuration_explicit(self):
        with patch.dict(os.environ, MOBSF_URL='', MOBSF_API_KEY=''):
            result = mobsf_native.scan(self.apk)
        self.assertEqual(result['status'], 'failed')
        self.assertIn('Docker Compose', result['limitations'][0])
