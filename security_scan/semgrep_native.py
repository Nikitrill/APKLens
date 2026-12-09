"""Client for the original, source-built Semgrep service."""
import os
from pathlib import Path
from concurrent.futures import CancelledError
import requests
from .semgrep_runtime import unavailable


def scan(output):
    endpoint = os.environ.get('SEMGREP_URL', '').rstrip('/')
    key = os.environ.get('SEMGREP_API_KEY', '')
    if not endpoint or not key:
        return unavailable('Semgrep не подключён. Запустите обновлённый Docker Compose.')
    output = Path(output)
    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(endpoint + '/scan/' + output.parent.name,
                headers={'Authorization': key}, timeout=(10, 660))
            if (output.parent / '.cancelled').exists():
                raise CancelledError('Анализ удалён')
            response.raise_for_status()
            value = response.json()
            if not isinstance(value, dict) or value.get('format') != 'semgrep-native-v1':
                raise ValueError('Invalid response')
            return value
    except (requests.RequestException, ValueError):
        return unavailable('Не удалось получить отчёт Semgrep. Проверьте журнал сервиса semgrep.')
