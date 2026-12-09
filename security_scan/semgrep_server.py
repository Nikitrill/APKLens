"""Internal transport for Semgrep; APK source volume is mounted read-only."""
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import threading
from concurrent.futures import CancelledError

from semgrep_runtime import scan, unavailable

busy = threading.BoundedSemaphore(2)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, value):
        raw = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self.reply(200 if self.path == '/health' else 404, {'ready': self.path == '/health'})

    def do_POST(self):
        key = os.environ.get('SEMGREP_API_KEY', '')
        if not key or not hmac.compare_digest(self.headers.get('Authorization', ''), key):
            return self.reply(403, {'error': 'Forbidden'})
        match = re.fullmatch(r'/scan/([a-f0-9]{32})', self.path)
        if not match:
            return self.reply(404, {'error': 'Unknown job'})
        root = Path(os.environ.get('DATA_DIR', '/data')).resolve()
        output = root / match[1] / 'output'
        if not output.is_dir() or output.is_symlink() or output.parent.is_symlink():
            return self.reply(404, {'error': 'Missing output'})
        if not busy.acquire(blocking=False):
            return self.reply(503, {'error': 'Scanner busy'})
        try:
            # Semgrep skips symlinks itself; reject them also at the service boundary.
            if any(p.is_symlink() for p in output.rglob('*')):
                return self.reply(200, unavailable('В исходниках обнаружена символическая ссылка.'))
            self.reply(200, scan(output))
        except CancelledError:
            self.reply(409, {'error': 'Job deleted'})
        except Exception:
            self.reply(500, {'error': 'Semgrep service failed'})
        finally:
            busy.release()


if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', 8000), Handler).serve_forever()
