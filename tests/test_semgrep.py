import json
import os
from pathlib import Path
import tempfile
import unittest
from concurrent.futures import CancelledError
from unittest.mock import patch

from security_scan import semgrep_runtime as runtime, semgrep_native


class SemgrepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.output = self.root / 'output'
        (self.output / 'java').mkdir(parents=True)
        self.report = {'version': runtime.VERSION, 'results': [{'check_id': 'test', 'extra': {'lines': 'literal secret'}}], 'errors': [], 'paths': {'scanned': ['java/A.java']}}

    def executable(self, report, exit_code=0, delay=False):
        raw = json.dumps(report, indent=3) + '\n'
        path = self.root / 'semgrep'
        path.write_text('#!/usr/bin/env python3\nimport sys,time\n' +
                        ('time.sleep(30)\n' if delay else '') +
                        f'sys.stdout.write({raw!r})\nsys.exit({exit_code})\n')
        path.chmod(0o755)
        return str(path), raw

    def test_native_json_preserved_and_failed_engine_not_replaced(self):
        binary, raw = self.executable(self.report)
        value = runtime.scan(self.output, binary)
        self.assertEqual(value['raw_json'], raw)
        self.assertEqual(value['report'], self.report)
        self.assertEqual(value['status'], 'completed')
        self.assertEqual(value['command'][-1], 'java')
        self.assertNotIn('--autofix', value['command'])
        self.assertEqual(runtime.scan(self.output, '/missing-semgrep')['status'], 'failed')

    def test_partial_errors_and_original_findings_survive(self):
        self.report['errors'] = [{'type': 'Timeout', 'message': 'fixture'}]
        binary, raw = self.executable(self.report, 2)
        result = runtime.scan(self.output, binary)
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['raw_json'], raw)
        self.assertEqual(result['report']['errors'], self.report['errors'])

    def test_no_sources_and_wrong_version(self):
        (self.output / 'java').rmdir()
        self.assertEqual(runtime.scan(self.output)['status'], 'skipped')
        (self.output / 'java').mkdir()
        self.report['version'] = '0.0.0'
        binary, _ = self.executable(self.report)
        self.assertEqual(runtime.scan(self.output, binary)['status'], 'failed')

    def test_skipped_files_are_partial(self):
        self.report['results'] = []
        self.report['paths']['skipped'] = [{'path': 'java/Large.java', 'reason': 'exceeded_size_limit'}]
        binary, _ = self.executable(self.report)
        self.assertEqual(runtime.scan(self.output, binary)['status'], 'partial')

    def test_deletion_cancels_process(self):
        binary, _ = self.executable(self.report, delay=True)
        (self.root / '.cancelled').touch()
        with self.assertRaises(CancelledError):
            runtime.scan(self.output, binary)

    def test_missing_service_explicit_and_response_preserved(self):
        with patch.dict(os.environ, SEMGREP_URL='', SEMGREP_API_KEY=''):
            self.assertEqual(semgrep_native.scan(self.output)['status'], 'failed')
        result = dict(format='semgrep-native-v1', report=self.report, raw_json=json.dumps(self.report))
        with patch.dict(os.environ, SEMGREP_URL='http://semgrep:8000', SEMGREP_API_KEY='fixture'), patch('security_scan.semgrep_native.requests.Session') as factory:
            factory.return_value.__enter__.return_value.post.return_value.json.return_value = result
            self.assertEqual(semgrep_native.scan(self.output), result)
