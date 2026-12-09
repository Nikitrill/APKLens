"""XAPK selection, expansion, result rendering and mixed-folder upload in Chromium."""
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


def archive(entries):
    stream = io.BytesIO()
    with ZipFile(stream, 'w') as z:
        for name, data in entries:
            z.writestr(name, data)
    return stream.getvalue()


with tempfile.TemporaryDirectory(prefix='xapk-ui-') as tmp, patch.dict(os.environ, DATA_DIR=tmp):
    root = Path(tmp)
    apk = archive([('AndroidManifest.xml', '<manifest/>'), ('assets/config.js', 'const x=1;')])
    bundle = archive([('base.apk', apk), ('split.apk', apk), ('main.obb', 'ignored')])
    upload = root / 'app.XAPK'
    upload.write_bytes(bundle)
    folder = root / 'mixed'
    folder.mkdir()
    (folder / 'plain.apk').write_bytes(apk)
    (folder / 'bundle.xapk').write_bytes(bundle)
    project = jobs.create_project('XAPK UI')
    server = make_server('127.0.0.1', 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path='/usr/bin/chromium', headless=True, args=['--no-sandbox'])
            page = browser.new_page(viewport={'width': 1280, 'height': 900})
            authenticate_browser(page, server.server_port)
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.goto(f'http://127.0.0.1:{server.server_port}/#project/{project["id"]}')
            expect(page.locator('#file')).to_have_attribute('accept', '.apk,.xapk')
            page.locator('#file').set_input_files(str(upload))
            expect(page.locator('#analyze')).to_be_enabled()
            page.locator('#analyze').click()
            expect(page.locator('#project-history .history-item')).to_have_count(2)
            with patch('decompile.run_tool', return_value=('unavailable', None)):
                while job := jobs.claim():
                    worker.process(job)
            page.reload()
            expect(page.locator('#container-info')).to_contain_text('app.XAPK')
            expect(page.locator('#container-info')).to_contain_text('APK в контейнере: 2')
            expect(page.locator('#container-info')).to_contain_text('OBB): 1')
            expect(page.locator('.security-tabs [role=tab]')).to_have_count(5)
            expect(page.locator('#download-code')).to_be_enabled()
            page.locator('#new-analysis').click()
            page.locator('#folder').set_input_files(str(folder))
            expect(page.locator('#file-title')).to_contain_text('2 APK/XAPK')
            page.locator('#analyze').click()
            expect(page.locator('#project-history .history-item')).to_have_count(5)
            page.set_viewport_size({'width': 390, 'height': 844})
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            assert not errors, errors
            browser.close()
    finally:
        server.shutdown()
        thread.join()
print('XAPK UI regressions passed')
