"""Deterministic UI regressions; runs against an isolated temporary Flask server."""
import os
import tempfile
import threading
from unittest.mock import patch
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright, expect
from webapp import app
from account_fixture import authenticate_browser
import jobs

with tempfile.TemporaryDirectory(prefix='apk-ui-') as tmp, patch.dict(os.environ, DATA_DIR=tmp):
    project = jobs.create_project('Проверка результатов')
    job = jobs.create('test.apk', project['id'])
    jobs.update(job['id'], state='partial', steps=[
        dict(tool='Ghidra', status='partial', inputs=['lib/arm64-v8a/libone.so'],
             output='native/library-000', detail='Не все функции обработаны.',
             duration_seconds=1.25, cache_hit=False, log='logs/ghidra-000.log',
             functions=dict(exported=3, failed=1, analysis_timed_out=True)),
        dict(tool='Ghidra', status='success', inputs=['lib/arm64-v8a/libtwo.so'],
             output='native/library-001', detail='Псевдокод.', duration_seconds=0.1, cache_hit=True),
        dict(tool='Hermes', status='unsupported', inputs=['assets/app.hbc'],
             output='payload', detail='Декодер не включён.')])
    server = make_server('127.0.0.1', 0, app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path='/usr/bin/chromium', headless=True, args=['--no-sandbox'])
            page = browser.new_page()
            authenticate_browser(page, server.server_port)
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.goto(f'http://127.0.0.1:{server.server_port}/#project/{project["id"]}/job/{job["id"]}')
            group = page.locator('.execution-group').filter(has=page.locator('strong', has_text='Ghidra'))
            expect(group.locator('.execution-group-summary')).to_contain_text('Частично')
            group.locator('.execution-group-summary').click()
            group.locator('.execution-item > summary').first.click()
            items = group.locator('.execution-item')
            expect(items.first.locator('pre')).to_have_text('lib/arm64-v8a/libone.so\nnative/library-000\nlogs/ghidra-000.log')
            expect(items.first.locator(':scope > :not(summary)')).to_have_count(1)
            items.nth(1).locator('summary').click()
            expect(items.nth(1).locator('pre')).to_have_text('lib/arm64-v8a/libtwo.so\nnative/library-001')
            expect(items.nth(1).locator(':scope > :not(summary)')).to_have_count(1)
            hermes = page.locator('.execution-group').filter(has=page.locator('strong', has_text='Hermes'))
            expect(hermes.locator('.execution-group-summary')).to_contain_text('Не поддерживается')
            page.set_viewport_size(dict(width=390, height=844))
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            assert not errors, errors
            browser.close()
            print('UI result regressions passed')
    finally:
        server.shutdown()
        thread.join()
