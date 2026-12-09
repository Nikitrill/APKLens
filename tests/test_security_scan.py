import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_scan import scan


class SecurityScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def put(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    def manifest(self, body='', attrs='', sdk='28', permissions=''):
        self.put('android/AndroidManifest.xml',
                 f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="demo">'
                 f'<uses-sdk android:targetSdkVersion="{sdk}"/>{permissions}'
                 f'<application {attrs}>{body}</application></manifest>')

    def engine(self, name):
        return next(e for e in scan(self.root)['engines'] if e['id'] == name)

    def test_five_profiles_and_missing_inputs_are_explicit(self):
        result = scan(self.root)
        self.assertEqual([e['id'] for e in result['engines']], ['mobsf', 'apkleaks', 'drozer', 'semgrep', 'mariana'])
        self.assertTrue(all(e['status'] == 'skipped' for e in result['engines'] if e['id'] not in ('mobsf', 'semgrep', 'mariana')))
        self.assertTrue(all(e['checks'] for e in result['engines'] if e['id'] not in ('mobsf', 'semgrep', 'mariana')))


    def test_apkleaks_keeps_original_values_and_categories(self):
        secret = 'AKIA' + 'Z' * 16
        self.put('java/resources/assets/config.js', f'const key = "{secret}";\nconst api = "https://api.example.org/v1";')
        result = scan(self.root)
        self.assertIn(secret, json.dumps(result))
        findings = next(e for e in result['engines'] if e['id'] == 'apkleaks')['findings']
        self.assertTrue(any(f['rule_id'] == 'apkleaks.AWS_API_Key' for f in findings))
        self.assertEqual(next(f for f in findings if f['rule_id'] == 'apkleaks.LinkFinder')['severity'], 'info')

    def test_mobsf_unexpected_failure_preserves_other_results(self):
        self.put('java/resources/config.js', '"https://api.example.org/v1"')
        self.manifest('<service android:name=".Open" android:exported="true"/>')
        with patch('security_scan.engine.mobsf_native.scan', side_effect=RuntimeError('unexpected')), self.assertLogs(level='ERROR'):
            engines = {e['id']: e for e in scan(self.root, apk=self.root / 'input.apk')['engines']}
        self.assertEqual(engines['mobsf']['status'], 'failed')
        self.assertTrue(engines['apkleaks']['findings'])
        self.assertTrue(engines['drozer']['findings'])

    def test_generic_password_redacted_in_other_engine_evidence(self):
        self.put('java/sources/Config.java', 'String password = "super-secret-value"; Log.d("tag", password);')
        self.assertNotIn('super-secret-value', json.dumps(scan(self.root)))

    def test_exported_and_permission_inheritance(self):
        self.manifest('<service android:name=".Open" android:exported="true"/>')
        finding = next(f for f in self.engine('drozer')['findings'] if f['rule_id'] == 'drozer.component.unprotected')
        self.assertIn('.Open', finding['element'])
        self.manifest('<service android:name=".Open" android:exported="true"/>',
                      'android:permission="demo.INTERNAL"', permissions=
                      '<permission android:name="demo.INTERNAL" android:protectionLevel="signature"/>')
        self.assertFalse(self.engine('drozer')['findings'])

    def test_disabled_and_nonexported_components_not_flagged(self):
        self.manifest('<service android:name=".Hidden" android:exported="false"/>'
                      '<receiver android:name=".Disabled" android:exported="true" android:enabled="false"/>')
        self.assertFalse(self.engine('drozer')['findings'])

    def test_provider_export_defaults_depend_on_sdk(self):
        body = '<provider android:name=".Data" android:authorities="demo.data"/>'
        self.manifest(body, sdk='28')
        self.assertFalse(self.engine('drozer')['findings'])
        self.manifest(body, sdk='16')
        self.assertTrue(any(f['rule_id'] == 'drozer.provider.unprotected' for f in self.engine('drozer')['findings']))

    def test_provider_read_permission_does_not_protect_write(self):
        self.manifest('<provider android:name=".Data" android:exported="true" android:readPermission="demo.SIG"/>',
                      permissions='<permission android:name="demo.SIG" android:protectionLevel="signature"/>')
        finding = next(f for f in self.engine('drozer')['findings'] if f['rule_id'] == 'drozer.provider.unprotected')
        self.assertIn('write', finding['evidence'])

    def test_android12_missing_export_is_configuration_not_confirmed_exposure(self):
        self.manifest('<activity android:name=".Main"><intent-filter><action android:name="x"/></intent-filter></activity>', sdk='31')
        self.assertFalse(any(f['rule_id'] == 'drozer.component.unprotected' for f in self.engine('drozer')['findings']))
        self.assertTrue(self.engine('drozer')['limitations'])

    def test_malformed_and_dtd_xml_are_not_clean_results(self):
        for content in ('<manifest', '<!DOCTYPE manifest [<!ENTITY x "hi">]><manifest>&x;</manifest>'):
            with self.subTest(content=content):
                self.put('android/AndroidManifest.xml', content)
                result = self.engine('drozer')
                self.assertEqual(result['status'], 'partial')
                self.assertTrue(result['limitations'])

    def test_symlinks_binary_and_oversized_files_are_skipped(self):
        outside = self.root.parent / (self.root.name + '-outside.java')
        outside.write_text('uri.getLastPathSegment();')
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        (self.root / 'link.java').symlink_to(outside)
        self.put('java/sources/Large.java', 'x' * 65)
        (self.root / 'binary.java').write_bytes(b'\x00sendStickyBroadcast(x);')
        with patch('security_scan.engine.MAX_FILE_BYTES', 64):
            result = scan(self.root)
        self.assertFalse(any(e['findings'] for e in result['engines']))
        self.assertGreaterEqual(result['coverage']['skipped_files'], 3)

    def test_adapted_finding_limit_does_not_truncate_apkleaks(self):
        self.put('java/resources/assets/a.js', '\n'.join(f'"https://example.org/{i}"' for i in range(5)))
        with patch('security_scan.engine.MAX_FINDINGS', 2):
            result = self.engine('apkleaks')
        self.assertEqual(len(result['findings']), 5)
        self.assertEqual(result['status'], 'completed')

    def test_manifest_findings_have_xml_location(self):
        self.manifest('<service android:name=".Open" android:exported="true"/>')
        finding = next(f for f in self.engine('drozer')['findings'] if f['rule_id'] == 'drozer.component.unprotected')
        self.assertEqual(finding['file'], 'android/AndroidManifest.xml')
        self.assertIn('application/service', finding['element'])

    def test_rule_catalog_examples(self):
        examples = {
            'drozer.provider.sql': ('db.rawQuery("select * from data where x=" + input, null);',
                                    'db.rawQuery("select * from data where x=?", args);'),
            'drozer.ipc.uri': ('uri.getLastPathSegment();', 'uri.getScheme();'),
            'apkleaks.Google_API_Key': ('"AIza' + 'A' * 35 + '"', '"AIza-short"'),
            'apkleaks.RSA_Private_Key': ('"-----BEGIN RSA PRIVATE KEY-----"', '"-----BEGIN PUBLIC KEY-----"'),
        }
        for rule_id, (positive, negative) in examples.items():
            for expected, source in ((True, positive), (False, negative)):
                with self.subTest(rule=rule_id, expected=expected):
                    self.put('java/sources/Sample.java', source)
                    findings = [f for e in scan(self.root)['engines'] for f in e['findings']]
                    self.assertEqual(any(f['rule_id'] == rule_id for f in findings), expected)


    def test_unknown_permission_is_review_item_not_unprotected_claim(self):
        self.manifest('<service android:name=".Public" android:exported="true" android:permission="android.permission.SOMETHING"/>')
        findings = self.engine('drozer')['findings']
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['rule_id'], 'drozer.component.permission')
        self.assertEqual(findings[0]['severity'], 'info')

    def test_url_credentials_and_query_are_redacted(self):
        self.put('config.js', '"https://user:ultrasecret@example.org/path?key=anothersecret#fragment"')
        output = json.dumps(scan(self.root))
        self.assertNotIn('ultrasecret', output)
        self.assertNotIn('anothersecret', output)

    def test_budget_and_timeout_report_partial(self):
        self.put('config.js', '"https://example.org"')
        for setting in ('MAX_TOTAL_BYTES', 'MAX_SECONDS', 'MAX_ENTRIES'):
            with self.subTest(setting=setting), patch('security_scan.engine.' + setting, 0):
                result = scan(self.root)
                self.assertTrue(result['coverage']['issues'])
                self.assertTrue(all(e['status'] == 'partial' for e in result['engines'] if e['id'] == 'drozer'))
                self.assertEqual(next(e for e in result['engines'] if e['id'] == 'apkleaks')['status'], 'skipped')

    def test_directory_only_tree_respects_entry_budget(self):
        for i in range(5):
            (self.root / str(i)).mkdir()
        with patch('security_scan.engine.MAX_ENTRIES', 2):
            result = scan(self.root)
        self.assertTrue(result['coverage']['issues'])

    def test_android_checks_not_applied_to_csharp_or_smali(self):
        self.put('csharp/App.cs', 'uri.getLastPathSegment();')
        self.put('android/smali/app.smali', 'uri.getLastPathSegment();')
        result = self.engine('drozer')
        self.assertFalse(result['findings'])
        self.assertEqual(result['status'], 'skipped')

    def test_package_names_not_confused_with_generated_directories(self):
        self.put('java/sources/com/example/security/Crypto.java', 'uri.getLastPathSegment();')
        findings = self.engine('drozer')['findings']
        self.assertTrue(any(f['rule_id'] == 'drozer.ipc.uri' for f in findings))


    def test_alias_resolves_equivalent_component_names(self):
        self.manifest('<activity android:name=".Main" android:exported="false" android:permission="demo.SIG"/>'
                      '<activity-alias android:name=".Alias" android:targetActivity="demo.Main" android:exported="true"/>',
                      permissions='<permission android:name="demo.SIG" android:protectionLevel="signature"/>')
        self.assertFalse(self.engine('drozer')['findings'])

    def test_original_binary_xml_with_decoded_copy_does_not_reduce_coverage(self):
        self.manifest()
        self.put('java/sources/Safe.java', 'class Safe {}')
        self.put('android/res/layout/main.xml', '<View/>')
        for name in ('payload/AndroidManifest.xml', 'android/original/AndroidManifest.xml', 'payload/res/layout/main.xml'):
            path = self.put(name, '')
            path.write_bytes(b'\x00binary-xml')
        result = scan(self.root)
        self.assertTrue(all(e['status'] == 'completed' for e in result['engines'] if e['id'] not in ('mobsf', 'semgrep', 'mariana')))
        self.assertEqual(result['coverage']['superseded_files'], 3)

    def test_binary_manifest_without_decoded_copy_still_marks_partial(self):
        path = self.put('payload/AndroidManifest.xml', '')
        path.write_bytes(b'\x00binary-xml')
        self.assertEqual(self.engine('drozer')['status'], 'partial')

    def test_react_native_text_bundle_is_scanned(self):
        self.put('java/resources/assets/index.android.bundle', 'const endpoint="https://api.example.org/v1";')
        findings = self.engine('apkleaks')['findings']
        self.assertTrue(any(f['rule_id'] == 'apkleaks.LinkFinder' for f in findings))


if __name__ == '__main__':
    unittest.main()
