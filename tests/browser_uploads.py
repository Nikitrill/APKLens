"""Folder upload and card deletion against an isolated real HTTP server."""
import io
import os
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from playwright.sync_api import sync_playwright, expect
from werkzeug.serving import make_server
import jobs
import worker
from webapp import app
from account_fixture import authenticate_browser


def apk(content):
    stream = io.BytesIO()
    with ZipFile(stream, 'w') as archive:
        archive.writestr('AndroidManifest.xml', '<manifest/>')
        archive.writestr('assets/config.js', content)
    return stream.getvalue()


with tempfile.TemporaryDirectory(prefix='upload-ui-', dir=Path(__file__).resolve().parents[1]) as tmp, patch.dict(os.environ, DATA_DIR=str(Path(tmp) / 'data')):
    folder = Path(tmp) / 'apps'
    (folder / 'nested').mkdir(parents=True)
    for index, name in enumerate(('one.apk', 'two.apk', 'nested/one.apk', 'four.APK')):
        (folder / name).write_bytes(apk(f'const url="https://api{index}.example.org/v1";'))
    (folder / 'notes.txt').write_text('Ignored')
    project = jobs.create_project('Папка APK')
    server = make_server('127.0.0.1', 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path='/usr/bin/chromium', headless=True, args=['--no-sandbox'])
            page = browser.new_page(viewport={'width': 1360, 'height': 1000})
            authenticate_browser(page, server.server_port)
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.goto(f'http://127.0.0.1:{server.server_port}/#project/{project["id"]}')
            expect(page.locator('.history-add')).to_have_count(0)
            expect(page.locator('#choose-folder')).to_be_visible()
            page.locator('#folder').set_input_files(str(folder))
            expect(page.locator('#file-title')).to_contain_text('4 APK')
            expect(page.locator('#file-description')).to_contain_text('Пропущено других файлов: 1')
            page.locator('#analyze').click()
            expect(page.locator('#project-history .history-item')).to_have_count(4)
            expect(page.locator('.history-delete')).to_have_count(4)
            # Delete a queued card and verify it never reaches the worker.
            deleted = jobs.list_project_jobs(project['id'])[0]['id']
            page.locator(f'.history-item[data-job-id="{deleted}"] .history-delete').click()
            expect(page.locator('#project-history .history-item')).to_have_count(3)
            assert jobs.get(deleted) is None
            with patch('decompile.run_tool', return_value=('unavailable', None)):
                while job := jobs.claim():
                    worker.process(job)
            # Each remaining card has independent persisted findings and archive.
            for job in jobs.list_project_jobs(project['id']):
                page.locator(f'.history-item[data-job-id="{job["id"]}"] a').click()
                expect(page.locator('#security-tab-apkleaks')).to_be_visible()
                assert jobs.get(job['id'])['report']['apk'] == job['filename']
                assert (jobs.directory(job['id']) / 'code.zip').exists()
            current = jobs.list_project_jobs(project['id'])[-1]
            page.locator(f'.history-item[data-job-id="{current["id"]}"] .history-delete').click()
            expect(page.locator('#project-history .history-item')).to_have_count(2)
            assert not jobs.directory(current['id']).exists()
            page.reload()
            expect(page.locator('#project-history .history-item')).to_have_count(2)
            page.locator('#theme-toggle').click()
            page.locator('.history-panel').screenshot(path='/tmp/apk-folder-cards.png')
            # Validation happens before sending a folder over the limit.
            page.locator('#new-analysis').click()
            page.evaluate('''() => {
                const file = new File(['x'], 'large.apk');
                Object.defineProperty(file, 'size', {value: 5 * 1024 ** 3 + 1});
                const transfer = new DataTransfer(); transfer.items.add(file);
                const input = document.getElementById('folder');
                Object.defineProperty(input, 'files', {configurable: true, value: transfer.files});
                input.dispatchEvent(new Event('change', {bubbles: true}));
            }''')
            expect(page.locator('#error')).to_contain_text('5 GiB')
            expect(page.locator('#analyze')).to_be_disabled()
            page.set_viewport_size({'width': 390, 'height': 844})
            page.locator('#project-view').screenshot(path='/tmp/apk-folder-mobile.png')
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
print('Folder upload and deletion UI regressions passed')
