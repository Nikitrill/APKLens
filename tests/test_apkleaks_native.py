import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from security_scan.apkleaks_native import analyze_tree


class NativeAPKLeaksTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tree = Path(self.tmp.name)

    def put(self, name, value):
        path = self.tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)

    def test_first_match_per_line_dedup_and_original_categories(self):
        source = '"https://api.example.org/a" "https://api.example.org/b"\n"text/plain"\n"myapp://example.org/login"\n"AIza' + 'A' * 35 + '"\n'
        self.put('sources/A.java', source)
        self.put('resources/B.txt', source)
        result = analyze_tree(self.tree, 'org.example')
        self.assertEqual(result['package'], 'org.example')
        values = {f['value']: f for f in result['findings'] if f['name'] == 'LinkFinder'}
        self.assertEqual(set(values), {'https://api.example.org/a', 'myapp://example.org/login'})
        self.assertEqual(values['https://api.example.org/a']['files'], ['java/resources/B.txt', 'java/sources/A.java'])
        self.assertIn('- https://api.example.org/a', result['console'])
        self.assertNotIn('- text/plain', result['console'])
        self.assertIn('AIza' + 'A' * 35, result['console'])
        raw = next(g for g in result['results'] if g['name'] == 'LinkFinder')
        self.assertIn('"text/plain"', raw['matches'])  # Original JSON differs from printed output.

    def test_quotes_merge_and_each_file_listed_once(self):
        self.put('A.java', '"https://example.org/a"\n\'https://example.org/a\'\n"https://example.org/a"\n')
        result = analyze_tree(self.tree)
        values = [f for f in result['findings'] if f['name'] == 'LinkFinder']
        self.assertEqual(len(values), 1)
        self.assertEqual(values[0]['files'], ['java/A.java'])
        self.assertEqual([p['line'] for p in values[0]['locations']], [1, 2, 3])

    def test_full_catalog_matches_local_upstream(self):
        import sys
        upstream = Path.home() / 'apkleaks'
        if not (upstream / 'apkleaks/apkleaks.py').exists():
            self.skipTest('Local upstream checkout not available')
        sys.path.insert(0, str(upstream))
        self.addCleanup(lambda: sys.path.remove(str(upstream)))
        try:
            from apkleaks.apkleaks import APKLeaks
            from apkleaks.utils import util
        except ImportError:
            self.skipTest('Local upstream CLI dependencies not installed')
        self.put('sources/One.java', '"https://api.example.org/v1" "ignored.json"\n"text/plain"\n'
                 '"https://api.example.org/v1"\n"myapp://example.org/a"\n'
                 'bearer xyz_123\n10.2.3.4\n"AKIA' + 'Z' * 16 + '"\n')
        self.put('resources/raw/unusual.extension', '"https://api.example.org/v1"\n"../routes/login"\n')
        (self.tree / 'binary').write_bytes(b'"https://ignored.org/a"\xff')
        scanner = APKLeaks.__new__(APKLeaks)
        scanner.json, scanner.fileout = True, io.StringIO()
        scanner.out_json = {'package': 'example', 'results': []}
        patterns = json.loads((upstream / 'config/regexes.json').read_text())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            for name, pattern in patterns.items():
                for expression in pattern if isinstance(pattern, list) else [pattern]:
                    scanner.extract(name, util.finder(expression, str(self.tree)))
        ours = analyze_tree(self.tree, 'example')
        self.assertEqual(ours['results'], scanner.out_json['results'])
        self.assertEqual(ours['console'], re.sub(r'\x1b\[[0-9;]*m', '', output.getvalue()).strip())
