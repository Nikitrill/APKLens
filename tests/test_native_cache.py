import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import native_cache
from decompile import decompile


class NativePerformanceTests(unittest.TestCase):
    def test_cache_validates_content_and_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'source'
            source.mkdir()
            (source / 'code.c').write_text('void test() {}')
            for failed, timed_out, expected in [(0, False, True), (1, False, False), (0, True, False)]:
                key = str(failed) + str(timed_out)
                (source / 'code.c.json').write_text(json.dumps(dict(exported=1, failed=failed, analysis_timed_out=timed_out)))
                native_cache.save(root / 'cache', key, source)
                self.assertEqual(native_cache.restore(root / 'cache', key, root / 'dest'), expected)
            (root / 'cache/0False/code.c').write_text('damaged')
            self.assertFalse(native_cache.restore(root / 'cache', '0False', root / 'dest'))

    def test_parallel_jobs_are_isolated_and_second_run_uses_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            launcher = root / 'ghidra/support/analyzeHeadless'
            launcher.parent.mkdir(parents=True)
            launcher.write_text('launcher')
            properties = root / 'ghidra/Ghidra/application.properties'
            properties.parent.mkdir()
            properties.write_text('version=1')
            apk = root / 'test.apk'
            names = ['lib/arm64-v8a/libone.so', 'lib/arm64-v8a/libtwo.so']
            with ZipFile(apk, 'w') as archive:
                for name in names:
                    archive.writestr(name, name)
            report = dict(decompilation_plan=[], artifacts=[dict(format='ELF', files=names)])
            barrier = threading.Barrier(2)
            directories = []
            def fake_run(argv, log, cwd, deadline, timeout, **kwargs):
                if str(argv[0]) != str(launcher):
                    return 'unavailable', None
                directories.append(cwd)
                barrier.wait(timeout=5)
                target = Path(argv[argv.index('ExportCode.java') + 1])
                target.parent.mkdir(parents=True)
                target.write_text('void function() {}')
                Path(str(target) + '.json').write_text(json.dumps(dict(exported=1, failed=0, analysis_timed_out=False)))
                return 'success', 0
            with patch.dict(os.environ, GHIDRA_PARALLELISM='2', GHIDRA_HEADLESS=str(launcher), GHIDRA_CACHE_DIR=str(root / 'cache')), patch('decompile.run_tool', side_effect=fake_run):
                for run in range(2):
                    work = root / str(run)
                    work.mkdir()
                    result = decompile(apk, report, work, lambda *args: None)
                    steps = [s for s in result['steps'] if s['tool'] == 'Ghidra']
                    self.assertEqual(len(steps), 2)
                    self.assertTrue(all(s['cache_hit'] == bool(run) for s in steps))
                    self.assertEqual({s['inputs'][0] for s in steps}, set(names))
                self.assertEqual(len(set(directories)), 2)
            binary = root / 'binary'
            binary.write_text('first')
            script = Path(__file__).parents[1] / 'scripts/ExportCode.java'
            key = native_cache.key_for(binary, launcher, script, {})
            binary.write_text('second')
            self.assertNotEqual(key, native_cache.key_for(binary, launcher, script, {}))
            self.assertNotEqual(key, native_cache.key_for(binary, launcher, script, {'cpus': 4}))
