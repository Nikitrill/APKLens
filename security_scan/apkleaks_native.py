"""APKLeaks v2.6.3 integration; matching and console formatting are vendored code."""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import CancelledError
from pathlib import Path
from xml.etree import ElementTree

from .vendor.apkleaks.apkleaks import APKLeaks
from .vendor.apkleaks.utils import util

PATTERNS = Path(__file__).parent / 'vendor/apkleaks/config/regexes.json'
REVISION = 'dd5271a3f3302732f7ad9f5c36e9704fff49193f'


def analyze_tree(tree, package=''):
    """Use upstream finder/extract verbatim in semantics, with occurrence callbacks.

    Sequential extraction avoids upstream's unjoined output threads. It changes only
    category ordering, not matches or the strings printed by APKLeaks.extract.
    """
    tree = Path(tree)
    patterns = json.loads(PATTERNS.read_text())
    scanner = APKLeaks.__new__(APKLeaks)
    scanner.json = True
    scanner.fileout = io.StringIO()
    scanner.out_json = {'package': package, 'results': []}
    scanner.scanned = False
    groups, output = {}, io.StringIO()
    locations = {}

    def collect(raw, path, line):
        locations.setdefault(raw, set()).add(('java/' + Path(path).relative_to(tree).as_posix(), line))

    def extracted(name, value, raw):
        groups.setdefault(name, {}).setdefault(value, set()).update(locations.get(raw, set()))

    scanner.on_result = extracted
    checks = []
    for name, pattern in patterns.items():
        count = 0
        for expression in pattern if isinstance(pattern, list) else [pattern]:
            locations = {}
            matches = util.finder(expression, str(tree), on_match=collect)
            with contextlib.redirect_stdout(output):
                scanner.extract(name, matches)
            count += len(matches)
        checks.append(dict(id='apkleaks.' + name, title=name, status='completed', matches=count))
    findings = []
    for name, values in groups.items():
        for value, sites in sorted(values.items()):
            ordered = [dict(file=file, line=line) for file, line in sorted(sites)]
            findings.append(dict(rule_id='apkleaks.' + name, name=name, title=name, value=value,
                                 evidence=value, locations=ordered,
                                 files=sorted({p['file'] for p in ordered}), severity='info',
                                 file=ordered[0]['file'] if ordered else '', line=ordered[0]['line'] if ordered else None))
    return dict(id='apkleaks', name='APKLeaks', status='completed', format='apkleaks-native-v1',
                version='2.6.3', revision=REVISION, findings=findings, checks=checks,
                checks_completed=len(checks), limitations=[], summary={'info': len(findings)},
                package=package, results=scanner.out_json['results'],
                console=re.sub(r'\x1b\[[0-9;]*m', '', output.getvalue()).strip(),
                reference='https://github.com/dwisiswant0/apkleaks')


def scan(output):
    """Run the upstream regex engine in an isolated process with a time bound."""
    started = time.monotonic()
    tree = Path(output) / 'java'
    patterns = json.loads(PATTERNS.read_text())
    result = dict(id='apkleaks', name='APKLeaks', status='skipped', format='apkleaks-native-v1',
                  version='2.6.3', revision=REVISION, findings=[], results=[], package='', console='',
                  checks=[dict(id='apkleaks.' + name, title=name, status='skipped', reason='Нет вывода JADX.') for name in patterns],
                  checks_completed=0, limitations=[], summary={}, reference='https://github.com/dwisiswant0/apkleaks')
    if not tree.is_dir() or not any(tree.rglob('*')):
        result['limitations'].append('APKLeaks требует декомпиляцию JADX с ресурсами. Результат JADX отсутствует.')
        return result
    package = ''
    manifest = tree / 'resources/AndroidManifest.xml'
    try:
        package = ElementTree.parse(manifest).getroot().get('package', '')
    except (OSError, ElementTree.ParseError):
        pass
    # JADX must not produce links outside its own output, even in compatibility mode.
    if any(p.is_symlink() for p in tree.rglob('*')):
        result.update(status='failed', limitations=['В выводе JADX обнаружена символическая ссылка. Проверка APKLeaks остановлена.'])
        return result
    with tempfile.TemporaryDirectory(prefix='apk-lens-apkleaks-') as temporary:
        target = Path(temporary) / 'result.json'
        try:
            command = [sys.executable, '-m', 'security_scan.apkleaks_native',
                       str(tree.resolve()), str(target), package]
            with subprocess.Popen(command, cwd=Path(__file__).resolve().parent.parent,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, env=dict(os.environ, PYTHONUTF8='1')) as process:
                try:
                    end = time.monotonic() + 600
                    while process.poll() is None:
                        if (Path(output).parent / '.cancelled').exists():
                            raise CancelledError('Анализ удалён')
                        if time.monotonic() >= end:
                            raise subprocess.TimeoutExpired(command, 600)
                        try:
                            process.wait(timeout=1)
                        except subprocess.TimeoutExpired:
                            pass
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait()
            if process.returncode != 0 or not target.exists():
                result.update(status='failed', limitations=['APKLeaks завершился с ошибкой; результаты недоступны.'])
            else:
                result = json.loads(target.read_text())
        except subprocess.TimeoutExpired:
            result.update(status='failed', limitations=['APKLeaks превысил лимит 10 минут; полный результат не получен.'])
    result['duration_seconds'] = round(time.monotonic() - started, 3)
    return result


if __name__ == '__main__':
    Path(sys.argv[2]).write_text(json.dumps(analyze_tree(sys.argv[1], sys.argv[3]), ensure_ascii=False))
