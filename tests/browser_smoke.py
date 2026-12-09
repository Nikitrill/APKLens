"""Optional UI smoke test: python3 tests/browser_smoke.py (running server required)."""
import os
from pathlib import Path
from zipfile import ZipFile
from playwright.sync_api import sync_playwright, expect

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path='/usr/bin/chromium', headless=True,
                                args=['--no-sandbox'])
    page = browser.new_page(viewport={'width': 1440, 'height': 1080})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.goto(os.environ.get('TEST_URL','http://127.0.0.1:8082'))
    page.locator('[name=login]').fill('n.peretyagin')
    page.locator('[name=password]').fill(os.environ['TEST_LOGIN_PASSWORD'])
    page.locator('#login button').click()
    expect(page.locator('#home-view')).to_be_visible()
    expect(page.locator('#project-view')).to_be_hidden()
    page.screenshot(path='/tmp/apk-lens-home.png', full_page=True, animations='disabled')
    def create_project(name):
        page.locator('#new-project').click()
        page.locator('#name-input').fill(name)
        page.locator('#dialog-submit').click()
        expect(page.locator('#project-title')).to_have_text(name)
        expect(page.locator('#name-dialog')).not_to_be_visible()
    create_project('Банк Android')
    first_url=page.url
    expect(page.locator('#profile-name')).to_have_text('Nikita Peretyagin')
    expect(page.locator('#profile-avatar')).to_have_text('NP')
    expect(page.locator('#name-dialog')).not_to_be_visible()
    page.screenshot(path='/tmp/apk-lens-project.png', full_page=True, animations='disabled')
    page.locator('#file').set_input_files({'name': 'sample.apk', 'mimeType': 'application/vnd.android.package-archive', 'buffer': Path('.tools/test-debug.apk').read_bytes()})
    with page.expect_response(lambda response: response.url.endswith('/api/jobs') and response.request.method == 'POST') as submitted:
        page.locator('#analyze').click()
    assert submitted.value.status == 202, (submitted.value.status, submitted.value.text())
    job_id = submitted.value.json()['id']
    page.wait_for_url('**/job/' + job_id)
    expect(page.locator('#state-badge')).not_to_have_text('ОЖИДАНИЕ')
    # Switching projects must not show the first project's task in the second.
    create_project('Сервисы')
    second_url=page.url
    expect(page.locator('#report')).to_be_hidden()
    expect(page.locator('#project-history .history-item:not(.history-add)')).to_have_count(0)
    page.locator('#project-list .project-link').filter(has_text='Сервисы').click(button='right')
    page.locator('#context-rename').click()
    page.locator('#name-input').fill('Сервисы · Android')
    page.locator('#dialog-submit').click()
    expect(page.locator('#project-title')).to_have_text('Сервисы · Android')
    page.goto(first_url)
    expect(page.locator('#state-badge')).to_have_text('ГОТОВО', timeout=60000)
    assert page.locator('#download-code').is_enabled()
    page.locator('#tab-languages').click()
    assert 'JVM' in page.locator('#languages').inner_text()
    page.locator('#tab-plan').click()
    assert 'JADX' in page.locator('#plan').inner_text()
    assert page.locator('#download').count() == 0
    with page.expect_download() as code_download:
        page.locator('#download-code').click()
    assert code_download.value.suggested_filename == 'Банк Android.zip'
    with ZipFile(code_download.value.path()) as z:
        assert any(name.endswith('TestActivity.java') for name in z.namelist())
    page.reload()
    expect(page.locator('#profile-name')).to_have_text('Nikita Peretyagin')
    expect(page.locator('#download-code')).to_be_enabled(timeout=60000)
    page.locator('#tab-technologies').click()
    page.screenshot(path='/tmp/apk-lens-report.png', full_page=True, animations='disabled')
    page.goto(second_url)
    expect(page.locator('#project-title')).to_have_text('Сервисы · Android')
    expect(page.locator('#report')).to_be_hidden()
    page.locator('#home-link').click()
    expect(page.locator('#home-view')).to_be_visible()
    page.screenshot(path='/tmp/apk-lens-home-projects.png', full_page=True, animations='disabled')
    page.set_viewport_size({'width': 390, 'height': 844})
    page.locator('#open-sidebar').click()
    expect(page.locator('#profile-button')).to_be_visible()
    page.screenshot(path='/tmp/apk-lens-sidebar-mobile.png', full_page=True, animations='disabled')
    page.locator('#close-sidebar').click()
    page.goto(first_url)
    expect(page.locator('#download-code')).to_be_enabled(timeout=60000)
    assert page.evaluate('() => document.documentElement.scrollWidth <= window.innerWidth')
    page.screenshot(path='/tmp/apk-lens-mobile.png', full_page=True, animations='disabled')
    page.locator('#reset').click()
    expect(page.locator('#empty')).to_be_visible()
    page.locator('#file').set_input_files({'name': 'broken.apk', 'mimeType': 'application/octet-stream', 'buffer': b'broken'})
    page.locator('#analyze').click()
    page.locator('#error').wait_for(state='visible')
    assert page.locator('#state-badge').inner_text() == 'ОШИБКА'
    assert not errors, errors
    browser.close()
    print('UI smoke passed: projects, rename, isolation, profile persistence, real APK, Java in ZIP, tabs, reload, reset, error, mobile navigation.')
