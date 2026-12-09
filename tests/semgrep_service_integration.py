"""Opt-in local HTTP contract with real Semgrep on PATH."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from unittest.mock import patch
import requests
from security_scan import semgrep_native

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'security_scan'))
from semgrep_server import Handler

with tempfile.TemporaryDirectory(prefix='apk-lens-service-') as tmp:
    output = Path(tmp) / ('a' * 32) / 'output'
    shutil.copytree(Path(__file__).parent / 'fixtures/semgrep', output)
    with patch.dict(os.environ, DATA_DIR=tmp, SEMGREP_API_KEY='fixture-only'):
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f'http://127.0.0.1:{server.server_port}'
            assert requests.get(url + '/health').status_code == 200
            assert requests.post(url + '/scan/' + 'a' * 32).status_code == 403
            with patch.dict(os.environ, SEMGREP_URL=url):
                result = semgrep_native.scan(output)
            assert result['status'] == 'completed', result
            assert len({r['check_id'] for r in result['report']['results']}) == 21
            assert json.loads(result['raw_json']) == result['report']
            print('Real Semgrep HTTP integration passed; all 21 rules represented; original JSON retained.')
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
