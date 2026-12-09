import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from detector import DetectionError, detect_apk


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.apk = Path(self.tmp.name) / 'sample.apk'

    def build(self, files):
        with ZipFile(self.apk, 'w') as archive:
            for name, data in {'AndroidManifest.xml': b'fixture', **files}.items():
                archive.writestr(name, data)
        return detect_apk(self.apk)

    def test_flutter_and_multiple_abis(self):
        result = self.build({'lib/arm64-v8a/libflutter.so': b'', 'lib/x86_64/libflutter.so': b'',
                             'assets/flutter_assets/AssetManifest.bin': b''})
        self.assertEqual(result['frameworks'][0]['name'], 'Flutter')
        self.assertEqual(result['frameworks'][0]['confidence'], 'high')
        self.assertEqual(len(result['frameworks'][0]['evidence']), 2)

    def test_multidex_and_hermes(self):
        dex = b'dex\n035\0' + bytes(104) + b'Lcom/facebook/react/ReactActivity;'
        result = self.build({'classes2.dex': dex, 'assets/index.android.bundle': b'',
                             'lib/arm64-v8a/libhermes.so': b''})
        self.assertEqual(result['frameworks'][0]['name'], 'React Native')
        self.assertEqual(result['components'][0]['name'], 'Hermes')

    def test_hermes_alone_does_not_prove_react_native(self):
        self.assertEqual(self.build({'lib/x86/libhermes.so': b''})['status'], 'unknown')

    def test_mixed_frameworks(self):
        result = self.build({'lib/x86/libflutter.so': b'', 'lib/x86/libunity.so': b''})
        self.assertEqual(len(result['frameworks']), 2)

    def test_generic_web_assets_are_not_cordova(self):
        self.assertEqual(self.build({'assets/www/index.html': b''})['frameworks'], [])

    def test_bad_dex_is_not_evidence(self):
        result = self.build({'classes.dex': b'Lcom/facebook/react/'})
        self.assertEqual(result['status'], 'unknown')
        self.assertTrue(any('заголовок' in x for x in result['warnings']))

    def test_read_limit(self):
        with patch('detector.MAX_DEX', 1):
            result = self.build({'classes.dex': bytes(112)})
        self.assertTrue(any('лимита' in x for x in result['warnings']))

    def test_non_apk(self):
        with ZipFile(self.apk, 'w') as archive:
            archive.writestr('random.txt', '')
        with self.assertRaises(DetectionError):
            detect_apk(self.apk)

    def test_corrupt_archive(self):
        self.apk.write_bytes(b'not a zip')
        with self.assertRaises(DetectionError):
            detect_apk(self.apk)

    def test_missing_file(self):
        with self.assertRaises(DetectionError):
            detect_apk(self.apk)

    def test_dex_is_not_proof_of_java(self):
        result = self.build({'classes.dex': b'dex\n035\0' + bytes(104)})
        self.assertEqual(result['languages'][0]['confidence'], 'unknown')
        self.assertIn('android_dex', [r['kind'] for r in result['decompilation_plan']])

    def test_kotlin_is_component_evidence(self):
        result = self.build({'classes.dex': b'dex\n035\0' + bytes(104) + b'Lkotlin/Metadata;'})
        self.assertIn('Kotlin', [x['name'] for x in result['languages']])
        self.assertEqual(result['primary_language'], 'unknown')

    def test_hermes_library_with_plain_js(self):
        result = self.build({'lib/x86/libhermes.so': b'\x7fELF',
                             'assets/index.android.bundle': b'console.log(1);'})
        kinds = [r['kind'] for r in result['decompilation_plan']]
        self.assertIn('javascript_text', kinds)
        self.assertNotIn('hermes_bytecode', kinds)

    def test_renamed_hermes_bundle(self):
        result = self.build({'assets/custom.hbc': bytes.fromhex('c61fbc03c103191f') + bytes(16)})
        self.assertIn('hermes_bytecode', [r['kind'] for r in result['decompilation_plan']])
        self.assertTrue(any(x['name'] == 'JavaScript' for x in result['languages']))

    def test_flutter_arm64_route(self):
        result = self.build({'lib/arm64-v8a/libflutter.so': b'\x7fELF',
                             'lib/arm64-v8a/libapp.so': b'\x7fELF'})
        self.assertIn('dart_aot', [r['kind'] for r in result['decompilation_plan']])
        self.assertIn('Dart', [x['name'] for x in result['languages']])

    def test_flutter_x86_not_sent_to_blutter(self):
        result = self.build({'lib/x86/libflutter.so': b'\x7fELF', 'lib/x86/libapp.so': b'\x7fELF'})
        self.assertNotIn('dart_aot', [r['kind'] for r in result['decompilation_plan']])

    def test_il2cpp_requires_metadata(self):
        result = self.build({'lib/arm64-v8a/libil2cpp.so': b'\x7fELF'})
        route = next(r for r in result['decompilation_plan'] if r['kind'] == 'unity_il2cpp')
        self.assertEqual(route['status'], 'missing_inputs')

    def test_native_does_not_imply_cpp(self):
        result = self.build({'lib/x86/libexample.so': b'\x7fELF'})
        self.assertEqual(result['languages'][0]['name'], 'Native code: source language unknown')

    def test_invalid_dex_not_routed(self):
        result = self.build({'classes.dex': b'bad'})
        self.assertNotIn('android_dex', [r['kind'] for r in result['decompilation_plan']])

    def test_unity_managed_assembly(self):
        result = self.build({'assets/bin/Data/Managed/Assembly-CSharp.dll': b'MZ'})
        route = next(r for r in result['decompilation_plan'] if r['kind'] == 'managed_assembly')
        self.assertEqual(route['status'], 'needs_validation')


if __name__ == '__main__':
    unittest.main()
