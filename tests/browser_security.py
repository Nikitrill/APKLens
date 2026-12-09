"""UI contract against real scan output; isolated database/server, no APK tools needed."""
import os
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright, expect
from werkzeug.serving import make_server

import jobs
from security_scan import scan
from webapp import app
from account_fixture import authenticate_browser


with tempfile.TemporaryDirectory(prefix='apk-security-ui-') as tmp, patch.dict(os.environ, DATA_DIR=tmp):
    root = Path(tmp) / 'fixture'
    (root / 'java/sources').mkdir(parents=True)
    (root / 'java/sources/Bad.java').write_text('Cipher.getInstance("AES/ECB/PKCS5Padding");\nLog.d("tag", "sample");\nsettings.setSafeBrowsingEnabled(false);')
    (root / 'java/config.js').write_text('\n'.join(f'const url{i} = "https://api.example.org/v{i}";' for i in range(60)) + '\nconst token = "AIza' + 'Z' * 35 + '";')
    (root / 'java/second.js').write_text('"https://api.example.org/v59"')
    security = scan(root)
    # Output from an untrusted decompiler must be text, never HTML.
    original = dict(package_name='test.example', app_name='Test app',
                    code_analysis={'findings': {'rule1': {'severity': 'high', 'description': '<img src=x onerror="window.injected=true">', 'files': {'A.java': '4'}}}},
                    appsec={'security_score': 73}, arbitrary_original_field=[False, None, 5],
                    urls=[{'urls': ['https://example.org/api', 'custom://route'], 'path': 'com/demo/A&amp;B.java'}])
    import json
    security['engines'][0] = dict(id='mobsf',name='MobSF',format='mobsf-native-v1',version='4.5.4',
        status='completed',findings=[],checks=[],limitations=[],summary={},report=original,raw_json=json.dumps(original))
    semgrep_report = dict(version='1.178.0', results=[dict(check_id='android-secrets.password',
        path='java/sources/Bad.java', start={'line': 1, 'col': 5}, end={'line': 1, 'col': 25},
        extra={'severity': 'WARNING', 'message': 'Встроенный пароль', 'lines': '<img src=x onerror="window.injected=true">'})], errors=[], paths={'scanned': ['java/sources/Bad.java']})
    security['engines'][3] = dict(id='semgrep', name='Semgrep', format='semgrep-native-v1', status='completed',
        findings=[], checks=[], limitations=[], report=semgrep_report, raw_json=json.dumps(semgrep_report), ruleset='apk-lens-android-secrets/1')
    # For a live parity check pass a job directory with JADX output and its input APK.
    mariana_work = os.environ.get('TEST_MARIANA_WORK')
    console = 'message <sample>\n  preserved indentation\n\n'
    mariana = next(e for e in security['engines'] if e['id'] == 'mariana')
    if mariana_work:
        from security_scan import mariana_native
        work = Path(mariana_work)
        mariana.update(mariana_native.scan(work / 'output', work / 'input.apk'))
        assert mariana['status'] == 'completed', mariana['limitations']
        console = (work / 'output/security/mariana-trench/console.log').read_bytes().decode('utf-8')
    else:
        mariana.update(console=console, status='completed', limitations=[])
    project = jobs.create_project('Security regression')
    job = jobs.create('security.apk', project['id'])
    report = dict(upload=dict(filename='security.apk', analysis_seconds=0.1), frameworks=[], components=[],
                  languages=[], dex_files=[], abis=[], decompilation_plan=[], artifacts=[], security=security)
    jobs.update(job['id'], state='partial', report=report)
    legacy = jobs.create('old.apk', project['id'])
    jobs.update(legacy['id'], state='completed', report={k: v for k, v in report.items() if k != 'security'})
    server = make_server('127.0.0.1', 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path='/usr/bin/chromium', headless=True, args=['--no-sandbox'])
            page = browser.new_page(viewport=dict(width=1280, height=900))
            authenticate_browser(page, server.server_port)
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            base = f'http://127.0.0.1:{server.server_port}/#project/{project["id"]}/job/'
            page.goto(base + job['id'])
            expect(page.locator('#security-results')).to_be_visible()
            expect(page.locator('.security-tabs [role=tab]')).to_have_count(5)
            expect(page.locator('.security-tabs [role=tab]').nth(2)).to_contain_text('Drozer')
            for engine in ('mobsf', 'apkleaks', 'drozer', 'semgrep', 'mariana'):
                page.locator(f'#security-tab-{engine}').click()
                expect(page.locator(f'#security-panel-{engine}')).to_be_visible()
            assert page.locator('#security-panel-mariana pre').text_content() == console
            expect(page.locator('#security-tab-qark')).to_have_count(0)
            expect(page.locator('#security-tab-mastg')).to_have_count(0)
            page.locator('#security-tab-mariana').focus()
            page.keyboard.press('ArrowRight')
            expect(page.locator('#security-tab-mobsf')).to_be_focused()
            expect(page.locator('#security-results')).not_to_contain_text(security['notice'])
            expect(page.locator('#security-results')).not_to_contain_text('Прочитано текстовых файлов:')
            page.locator('#security-tab-apkleaks').click()
            endpoints = page.locator('#security-panel-apkleaks .apkleaks-category').filter(has_text='[LinkFinder]')
            expect(endpoints).to_have_count(1)
            expect(page.locator('#security-panel-apkleaks .apkleaks-category')).to_have_count(2)
            endpoints.locator(':scope > summary').click()
            expect(endpoints.locator('.apkleaks-value')).to_have_count(61)
            expect(endpoints).to_contain_text('https://api.example.org/v59')
            last = endpoints.locator('.apkleaks-value').filter(has_text='https://api.example.org/v59')
            last.locator('summary').click()
            expect(last).to_contain_text('java/config.js · строки 60')
            expect(last).to_contain_text('java/second.js · строки 1')
            expect(page.locator('#security-filter-apkleaks')).to_have_count(0)
            expect(page.locator('#security-panel-apkleaks')).to_contain_text('[Google_API_Key]')
            page.locator('#security-results').screenshot(path='/tmp/apkleaks-native-desktop.png', animations='disabled')
            page.locator('#security-tab-semgrep').click()
            semgrep = page.locator('#security-panel-semgrep')
            expect(semgrep).to_contain_text('android-secrets.password')
            expect(semgrep.locator('img')).to_have_count(0)
            expect(semgrep.locator('.semgrep-source')).to_have_attribute('href',
                f'/api/jobs/{job["id"]}/source?scope=output&path=java%2Fsources%2FBad.java')
            with page.expect_download() as info:
                semgrep.get_by_role('button', name='Скачать оригинальный JSON Semgrep').click()
            assert json.loads(Path(info.value.path()).read_text()) == semgrep_report
            page.locator('#security-results').screenshot(path='/tmp/semgrep-desktop.png', animations='disabled')
            page.locator('#security-tab-mobsf').click()
            mobsf=page.locator('#security-panel-mobsf')
            expect(mobsf).to_contain_text('MobSF 4.5.4')
            expect(mobsf).to_contain_text('arbitrary_original_field')
            expect(mobsf.locator('.mobsf-urls details')).to_have_count(0)
            expect(mobsf.locator('.mobsf-url')).to_have_count(2)
            expect(mobsf.locator('.mobsf-url').first).to_contain_text('https://example.org/api')
            expect(mobsf.locator('.mobsf-url a').first).to_have_text('com/demo/A&B.java')
            expect(mobsf.locator('.mobsf-url a').first).to_have_attribute('href',
                f'/api/jobs/{job["id"]}/source?path=com%2Fdemo%2FA%26B.java')
            expect(page.locator('#security-filter-mobsf')).to_have_count(0)
            field=mobsf.locator('.mobsf-report > details').filter(has=page.locator('summary',has_text='code_analysis'))
            field.locator(':scope > summary').click()
            field.locator('details > summary').first.click()
            field.locator('details details > summary').first.click()
            expect(field).to_contain_text('<img src=x')
            expect(field.locator('img')).to_have_count(0)
            assert page.evaluate('window.injected') is None
            with page.expect_download() as info:
                mobsf.get_by_role('button',name='Скачать оригинальный JSON MobSF').click()
            assert json.loads(Path(info.value.path()).read_text()) == original
            page.locator('#security-results').screenshot(path='/tmp/mobsf-native-desktop.png', animations='disabled')
            page.locator('#theme-toggle').click()
            page.set_viewport_size(dict(width=390, height=844))
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            page.locator('#security-results').screenshot(path='/tmp/mobsf-native-mobile.png', animations='disabled')
            page.goto(base + legacy['id'])
            expect(page.locator('#security-results')).to_contain_text('Для этого отчёта анализ безопасности не выполнялся')
            assert not errors, errors
            browser.close()
            print('Security UI regressions passed')
    finally:
        server.shutdown()
        thread.join()
