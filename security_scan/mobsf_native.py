"""Use the complete vendored MobSF service and preserve its original JSON report."""
import hashlib
import logging
import os
from pathlib import Path
import time
import uuid

import requests
from .concurrency import resource_lock

VERSION = '4.5.4'
REVISION = '7a4785fb3b55949231dd2b5d7df82ccba02a114f'


class APKUpload:
    """Length-known streaming multipart body; never load a whole APK into RAM."""

    def __init__(self, path, filename):
        self.path = Path(path)
        self.boundary = uuid.uuid4().hex
        filename = Path(filename.replace('\\', '/')).name.replace('"', '_').replace('\r', '_').replace('\n', '_')
        self.prefix = (f'--{self.boundary}\r\nContent-Disposition: form-data; name="file"; '
                       f'filename="{filename}"\r\nContent-Type: application/vnd.android.package-archive\r\n\r\n').encode()
        self.suffix = f'\r\n--{self.boundary}--\r\n'.encode()

    def __len__(self):
        return len(self.prefix) + self.path.stat().st_size + len(self.suffix)

    def __iter__(self):
        yield self.prefix
        with self.path.open('rb') as source:
            while chunk := source.read(1024 * 1024):
                yield chunk
        yield self.suffix


def unavailable(reason):
    return dict(id='mobsf', name='MobSF', format='mobsf-native-v1', version=VERSION,
                revision=REVISION, status='failed', findings=[], checks=[], summary={},
                limitations=[reason], report=None)


def scan(apk, filename=None):
    if not os.environ.get('MOBSF_URL') or not os.environ.get('MOBSF_API_KEY'):
        return _scan(apk, filename)
    try:
        with Path(apk).open('rb') as source:
            checksum = hashlib.file_digest(source, 'md5').hexdigest()
    except OSError:
        return unavailable('Не удалось прочитать APK для MobSF.')
    # MobSF stores uploaded files by MD5. Hold through delete_scan as well.
    with resource_lock(('mobsf', os.environ['MOBSF_URL'], checksum),
                       lambda: (Path(apk).parent / '.cancelled').exists()):
        return _scan(apk, filename)


def _scan(apk, filename=None):
    endpoint = os.environ.get('MOBSF_URL', '').rstrip('/')
    key = os.environ.get('MOBSF_API_KEY', '')
    if not endpoint or not key:
        return unavailable('Оригинальный MobSF не подключён. Запустите приложение через обновлённый Docker Compose.')
    started = time.monotonic()
    with requests.Session() as session:
        session.trust_env = False
        session.headers['Authorization'] = key
        checksum = None

        def post(route, timeout=60, **kwargs):
            response = session.post(endpoint + '/api/v1/' + route, timeout=(10, timeout), **kwargs)
            response.raise_for_status()
            value = response.json()
            if not isinstance(value, dict) or value.get('error'):
                raise ValueError('MobSF вернул ошибку: ' + str(value.get('error') if isinstance(value, dict) else 'неверный формат')[:500])
            return value, response.text

        try:
            body = APKUpload(apk, filename or Path(apk).name)
            uploaded, _ = post('upload', timeout=300, data=body,
                               headers={'Content-Type': 'multipart/form-data; boundary=' + body.boundary})
            checksum = uploaded.get('hash')
            with Path(apk).open('rb') as source:
                expected = hashlib.file_digest(source, 'md5').hexdigest()
            if checksum != expected:
                checksum = None
                raise ValueError('MobSF вернул hash, не соответствующий загруженному APK.')
            analysis, _ = post('scan', timeout=3600, data={'hash': checksum})
            if analysis.get('task_id') or analysis.get('task'):
                raise ValueError('MobSF настроен на асинхронный анализ. Для встроенного сервиса нужен MOBSF_ASYNC_ANALYSIS=0.')
            report, raw = post('report_json', timeout=300, data={'hash': checksum})
            if report.get('md5') != checksum or not report.get('package_name'):
                raise ValueError('MobSF не вернул полный Android-отчёт для этого APK.')
            return dict(id='mobsf', name='MobSF', format='mobsf-native-v1', version=VERSION,
                        revision=REVISION, status='completed', findings=[], checks=[], summary={},
                        limitations=[], report=report, raw_json=raw,
                        duration_seconds=round(time.monotonic() - started, 3))
        except (requests.RequestException, ValueError, OSError) as exc:
            # Do not silently replace an unavailable original engine with heuristic rules.
            return unavailable(str(exc) if isinstance(exc, ValueError) else
                               'Не удалось получить отчёт оригинального MobSF. Проверьте журнал сервиса mobsf.')
        finally:
            if checksum:
                try:
                    deleted, _ = post('delete_scan', timeout=30, data={'hash': checksum})
                    if deleted.get('deleted') != 'yes':
                        logging.warning('MobSF did not confirm cleanup of uploaded APK')
                except (requests.RequestException, ValueError):
                    logging.warning('MobSF upload cleanup failed; inspect the mobsf data volume')
