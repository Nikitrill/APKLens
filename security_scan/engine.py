"""Native scanners and bounded Drozer checks. Never executes scanned APK code."""
import bisect
import hashlib
import logging
import os
import re
import time
from concurrent.futures import CancelledError
from pathlib import Path

from . import manifest
from . import mariana_native, apkleaks_native, mobsf_native, semgrep_native
from .rules import COMPILED, NAMES, REFERENCES, code_views, redact

MAX_FILE_BYTES = 2 * 1024**2
MAX_TOTAL_BYTES = 64 * 1024**2
MAX_ENTRIES = 20000
MAX_SECONDS = 120
MAX_FINDINGS = 500
TEXT_EXTENSIONS = {'.java', '.kt', '.smali', '.xml', '.json', '.js', '.jsx', '.ts', '.tsx',
                   '.c', '.h', '.cpp', '.cs', '.dart', '.txt', '.properties', '.yaml', '.yml',
                   '.html', '.htm', '.conf', '.cfg', '.ini', '.pem', '.key', '.env', '.bundle'}
NOTICE = ('APKLeaks, MobSF и Semgrep используют оригинальный код; Drozer — адаптированные статические проверки. '
          'Совпадения не доказывают эксплуатацию; '
          'отсутствие совпадений не доказывает безопасность.')


def scan(output, progress=None, *, apk=None, filename=None):
    output = Path(output).resolve()
    started = time.monotonic()
    deadline = started + MAX_SECONDS
    engines = {key: dict(id=key, name=name, status='skipped', findings=[], checks=[],
                        limitations=[], summary={}, duration_seconds=0, reference=REFERENCES[key])
               for key, name in NAMES.items()}
    coverage = dict(files_scanned=0, java_files=0, bytes_scanned=0, skipped_files=0,
                    duplicate_files=0, superseded_files=0, entries_seen=0, issues=[], manifest=None)
    checks = {}
    source_rules = [(rule, pattern) for rule, pattern in COMPILED if rule.engine != 'apkleaks']
    for rule, _ in source_rules:
        check = dict(id=rule.id, title=rule.title, status='skipped', files=0, matches=0,
                     reason='Нет подходящих текстовых файлов.' if rule.engine == 'apkleaks' else 'Нет Java/Kotlin-кода.')
        checks[rule.id] = check
        engines[rule.engine]['checks'].append(check)
    for key, definition in manifest.CHECKS.items():
        check = dict(id=key, title=definition[0], status='skipped', files=0, matches=0,
                     reason='Нет читаемого манифеста.' if '.network.' not in key else 'Network Security Config не задана или недоступна.')
        checks[key] = check
        engines[key.split('.')[0]]['checks'].append(check)
    truncated = set()
    seen_findings = set()

    def issue(message):
        if len(coverage['issues']) < 30 and message not in coverage['issues']:
            coverage['issues'].append(message)

    def mark(check):
        check.update(status='completed', files=check['files'] + 1, reason='')

    def emit(rule_id, title, severity, file, line, evidence, description, recommendation,
             confidence='medium', element=None):
        engine_id = rule_id.split('.')[0]
        engine = engines[engine_id]
        # Compare evidence locally; never persist a secret in an identifier or result.
        identity = (rule_id, file, line, element, evidence)
        if identity in seen_findings:
            return True
        if len(engine['findings']) >= MAX_FINDINGS:
            truncated.add(engine_id)
            return False
        seen_findings.add(identity)
        finding = dict(rule_id=rule_id, title=title, severity=severity, confidence=confidence,
                       file=file, line=line, element=element, evidence=redact(evidence)[:600],
                       description=description, recommendation=recommendation,
                       reference=REFERENCES[engine_id])
        engine['findings'].append(finding)
        checks[rule_id]['matches'] += 1
        return True

    xml_files = {}
    hashes = set()
    stop = False
    if progress:
        progress('Индексация и проверка исходников')

    def walk_error(error):
        coverage['skipped_files'] += 1
        issue('Не удалось прочитать часть дерева файлов.')

    for folder, dirs, files in os.walk(output, followlinks=False, onerror=walk_error):
        # Traversal stays inside decompiler output. Exclude own reports/logs on reruns.
        dirs[:] = sorted(d for d in dirs if Path(folder) != output or d not in ('logs', 'security', '.git', 'home'))
        for name in list(dirs):
            path = Path(folder) / name
            if path.is_symlink():
                dirs.remove(name)
                coverage['skipped_files'] += 1
                issue('Символические ссылки пропущены.')
        coverage['entries_seen'] += len(dirs)
        if time.monotonic() >= deadline or coverage['entries_seen'] > MAX_ENTRIES:
            issue('Достигнут лимит времени или количества записей дерева; проверка неполная.')
            break
        for name in sorted(files):
            coverage['entries_seen'] += 1
            if time.monotonic() >= deadline or coverage['entries_seen'] > MAX_ENTRIES:
                issue('Достигнут лимит времени или количества записей дерева; проверка неполная.')
                stop = True
                break
            path = Path(folder) / name
            relative = path.relative_to(output).as_posix()
            if relative in ('report.json', 'README.txt'):
                continue
            if path.is_symlink():
                coverage['skipped_files'] += 1
                issue('Символические ссылки пропущены.')
                continue
            if path.suffix.lower() not in TEXT_EXTENSIONS and name != '.env':
                continue
            decoded = ('android/AndroidManifest.xml' if relative == 'android/original/AndroidManifest.xml'
                       else 'android/' + relative[len('payload/'):] if relative.startswith('payload/') else None)
            if path.suffix.lower() == '.xml' and decoded in xml_files:
                # Apktool already supplied the readable representation of this original.
                coverage['superseded_files'] += 1
                continue
            try:
                if not path.is_file() or not path.resolve().is_relative_to(output):
                    continue
                size = path.stat().st_size
                if size > MAX_FILE_BYTES:
                    coverage['skipped_files'] += 1
                    issue(f'Файл больше лимита {MAX_FILE_BYTES // 1024} KiB: {relative[:200]}')
                    continue
                if coverage['bytes_scanned'] + size > MAX_TOTAL_BYTES:
                    issue('Достигнут общий лимит чтения; проверка неполная.')
                    stop = True
                    break
                with path.open('rb') as source:
                    data = source.read(MAX_FILE_BYTES + 1)
                coverage['bytes_scanned'] += len(data)
                if len(data) > MAX_FILE_BYTES or b'\x00' in data:
                    raise ValueError('бинарный файл или превышен лимит')
                text = data.decode('utf-8-sig')
            except (OSError, UnicodeError, ValueError):
                coverage['skipped_files'] += 1
                issue(f'Недоступный или нетекстовый файл: {relative[:200]}')
                continue
            if path.suffix.lower() == '.xml':
                xml_files[relative] = text
            # Different language families must not suppress a Java scan of identical text.
            is_java = path.suffix.lower() in ('.java', '.kt')
            fingerprint = (is_java, hashlib.sha256(data).digest())
            if fingerprint in hashes:
                coverage['duplicate_files'] += 1
                continue
            hashes.add(fingerprint)
            coverage['files_scanned'] += 1
            coverage['java_files'] += int(is_java)
            clean, mask = code_views(text) if is_java else (text, '')
            newlines = [match.start() for match in re.finditer('\n', text)]
            for rule, pattern in source_rules:
                if time.monotonic() >= deadline:
                    issue('Достигнут лимит времени; проверка неполная.')
                    stop = True
                    break
                if rule.engine in truncated or (rule.engine != 'apkleaks' and not is_java):
                    continue
                mark(checks[rule.id])
                if rule.requires and not re.search(rule.requires, mask):
                    continue
                source = text if rule.engine == 'apkleaks' else clean
                for match in pattern.finditer(source):
                    if time.monotonic() >= deadline:
                        issue('Достигнут лимит времени; проверка неполная.')
                        stop = True
                        break
                    if rule.engine != 'apkleaks' and not mask[match.start():match.start() + 1].strip():
                        continue  # An API name inside a string literal is not a call.
                    if rule.id in ('apkleaks.assignment', 'apkleaks.xml_secret'):
                        value = match.group(1).strip().lower()
                        if any(x in value for x in ('example', 'placeholder', 'your_', 'changeme', '${', 'test_', 'dummy')) or value.startswith('@string/'):
                            continue
                    line = bisect.bisect_left(newlines, match.start()) + 1
                    if rule.secret:
                        evidence = '[СКРЫТО: возможный секрет; проверьте указанный файл и строку]'
                    elif rule.engine == 'apkleaks':
                        evidence = redact(match.group())
                    else:
                        # Show the matched expression, not unrelated literals on the same
                        # (possibly minified) line. Redaction and discovery have different goals.
                        evidence = redact(match.group())
                    if not emit(rule.id, rule.title, rule.severity, relative, line, evidence,
                                rule.description, rule.recommendation, rule.confidence):
                        break
            if stop:
                break
        if stop:
            break

    if progress:
        progress('Проверка манифеста и Android-компонентов')
    candidates = ['android/AndroidManifest.xml', 'java/resources/AndroidManifest.xml', 'payload/AndroidManifest.xml']
    selected = next((p for p in candidates if p in xml_files), None)
    manifest_problem = None
    if selected and time.monotonic() < deadline:
        try:
            root, limitations = manifest.analyze(xml_files[selected], selected, emit)
            coverage['manifest'] = selected
            for key, check in checks.items():
                if key in manifest.CHECKS and '.network.' not in key:
                    mark(check)
            for engine_id in ('drozer',):
                engines[engine_id]['limitations'].extend(limitations)
        except (ValueError, manifest.ET.ParseError, RecursionError):
            manifest_problem = 'Манифест найден, но не разобран; проверки Android-компонентов не завершены.'
    elif selected:
        manifest_problem = 'Манифест не проверен из-за лимита времени.'
    if manifest_problem:
        for engine_id in ('drozer',):
            engines[engine_id]['limitations'].append(manifest_problem)
    severity_order = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}
    for engine in engines.values():
        engine['limitations'].extend(coverage['issues'])
        if engine['id'] in truncated:
            engine['limitations'].append(f'Достигнут лимит {MAX_FINDINGS} находок; список неполный.')
        completed = sum(c['status'] == 'completed' for c in engine['checks'])
        # Optional absent network config is not a failed scan; missing Java/manifest is.
        required_skips = [c for c in engine['checks'] if c['status'] == 'skipped' and c.get('required', True) and '.network.' not in c['id']]
        if engine['limitations']:
            engine['status'] = 'partial'
        elif not completed:
            engine['status'] = 'skipped'
        elif required_skips:
            engine['status'] = 'partial'
        else:
            engine['status'] = 'completed'
        if required_skips:
            engine['limitations'].extend(dict.fromkeys(c['reason'] for c in required_skips))
        if engine['id'] == 'drozer':
            engine['limitations'].append('Только статические признаки: IPC-вызовы, доступ к данным и эксплуатация на устройстве не проверялись.')
        engine['findings'].sort(key=lambda f: (severity_order[f['severity']], f['file'], f['line'] or 0, f['rule_id']))
        engine['summary'] = {level: sum(f['severity'] == level for f in engine['findings']) for level in severity_order}
        engine['checks_completed'] = completed
        engine['duration_seconds'] = round(time.monotonic() - started, 3)
    if progress:
        progress('APKLeaks: оригинальные правила и вывод')
    try:
        engines['apkleaks'] = apkleaks_native.scan(output)
    except CancelledError:
        raise
    except Exception:
        logging.exception('APKLeaks analysis failed')
        engines['apkleaks'].update(status='failed', format='apkleaks-native-v1',
                                  limitations=['APKLeaks завершился с ошибкой; результаты недоступны.'])
    if progress:
        progress('MobSF: оригинальный анализ APK')
    try:
        engines['mobsf'] = mobsf_native.scan(apk, filename) if apk else mobsf_native.unavailable(
            'Для оригинального MobSF требуется исходный APK.')
    except CancelledError:
        raise
    except Exception:
        logging.exception('MobSF integration failed')
        engines['mobsf'] = mobsf_native.unavailable('Внутренняя ошибка интеграции MobSF; остальные результаты сохранены.')
    if progress:
        progress('Semgrep: поиск встроенных секретов')
    try:
        engines['semgrep'] = semgrep_native.scan(output)
    except CancelledError:
        raise
    except Exception:
        logging.exception('Semgrep integration failed')
        engines['semgrep'] = semgrep_native.unavailable('Внутренняя ошибка интеграции Semgrep; остальные результаты сохранены.')
    if progress:
        progress('Mariana Trench: анализ DEX с исходниками JADX')
    try:
        engines['mariana'] = mariana_native.scan(output, apk)
    except CancelledError:
        raise
    except Exception:
        logging.exception('Mariana Trench analysis failed')
        engines['mariana'].update(status='failed', limitations=['Ошибка запуска Mariana Trench.'])
    return dict(version=1, implementation='apk-lens-static/3', notice=NOTICE,
                engines=list(engines.values()), coverage=coverage,
                duration_seconds=round(time.monotonic() - started, 3))
