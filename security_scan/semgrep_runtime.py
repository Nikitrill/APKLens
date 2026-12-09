"""Run the real Semgrep CLI with fixed local rules; preserve its JSON verbatim."""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
from concurrent.futures import CancelledError

VERSION = '1.178.0'
REVISION = 'c9ebd1a0ead40f81302c72d60cc73c444a4afe87'
RULES = Path(__file__).with_name('semgrep_rules') / 'android-secrets.yaml'
TARGETS = ('java', 'android', 'csharp', 'native', 'flutter', 'payload')


def unavailable(message):
    return dict(id='semgrep', name='Semgrep', format='semgrep-native-v1', version=VERSION,
                revision=REVISION, status='failed', findings=[], checks=[], summary={},
                limitations=[message], report=None)


def command(targets, binary='semgrep'):
    return [binary, 'scan', '--config', str(RULES.resolve()), '--json', '--verbose', '--metrics=off',
            '--disable-version-check', '--no-git-ignore', '--no-rewrite-rule-ids',
            '--jobs=2', '--max-target-bytes=10000000', '--timeout=10',
            '--timeout-threshold=3', *targets]


def scan(output, binary='semgrep'):
    output = Path(output).resolve()
    targets = [name for name in TARGETS if (output / name).is_dir()]
    if not targets:
        result = unavailable('Нет декомпилированного кода или ресурсов для Semgrep.')
        result['status'] = 'skipped'
        return result
    argv = command(targets, binary)
    with tempfile.TemporaryDirectory(prefix='apk-lens-semgrep-') as tmp:
        home = Path(tmp)
        env = dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, SEMGREP_SEND_METRICS='off',
                   SEMGREP_ENABLE_VERSION_CHECK='0', NO_COLOR='1')
        env.pop('SEMGREP_APP_TOKEN', None)
        rawfile, logfile = home / 'result.json', home / 'stderr.txt'
        try:
            with rawfile.open('wb') as stdout, logfile.open('wb') as stderr:
                process = subprocess.Popen(argv, cwd=output, env=env, stdout=stdout,
                    stderr=stderr, stdin=subprocess.DEVNULL, start_new_session=True)
                try:
                    end = time.monotonic() + 600
                    while process.poll() is None:
                        if (output.parent / '.cancelled').exists() or not output.is_dir():
                            raise CancelledError('Анализ удалён')
                        if time.monotonic() > end:
                            return unavailable('Semgrep превысил лимит 10 минут; полного отчёта нет.')
                        if rawfile.stat().st_size + logfile.stat().st_size > 64 * 1024**2:
                            return unavailable('Отчёт Semgrep превысил лимит 64 MiB.')
                        try:
                            process.wait(timeout=0.25)
                        except subprocess.TimeoutExpired:
                            pass
                finally:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
            raw = rawfile.read_text(encoding='utf-8')
            report = json.loads(raw)
            if not isinstance(report, dict) or not isinstance(report.get('results'), list):
                return unavailable('Semgrep вернул некорректный отчёт.')
            if report.get('version') != VERSION:
                return unavailable('Версия Semgrep не совпадает с зафиксированной ' + VERSION)
            errors = report.get('errors', [])
            skipped = report.get('paths', {}).get('skipped', [])
            status = 'completed' if process.returncode == 0 and not errors and not skipped else 'partial'
            if process.returncode not in (0, 1) and not report['results']:
                status = 'failed'
            result = dict(id='semgrep', name='Semgrep', format='semgrep-native-v1', version=VERSION,
                revision=REVISION, status=status, findings=[], checks=[], summary={},
                limitations=[] if status == 'completed' else ['Semgrep сообщил об ошибках или пропусках; подробности в оригинальном отчёте и журнале.'],
                report=report, raw_json=raw, console=logfile.read_text(encoding='utf-8', errors='replace'),
                exit_code=process.returncode, command=argv[1:], ruleset='apk-lens-android-secrets/1',
                rules_sha256=hashlib.sha256(RULES.read_bytes()).hexdigest())
            return result
        except (OSError, ValueError):
            return unavailable('Не удалось запустить Semgrep или прочитать его JSON-отчёт.')
