#!/usr/bin/env python3
"""Offline, heuristic Android APK technology detector (Python 3.10+)."""
import argparse
import json
import re
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile
from apk_profile import build_profile

# Each independent signature contributes once, even across multiple ABIs/DEX files.
RULES = {
    'Flutter': [('file', r'lib/[^/]+/libflutter\.so', 3), ('file', r'assets/flutter_assets/.+', 2), ('dex', 'Lio/flutter/embedding/', 1)],
    'React Native': [('file', r'lib/[^/]+/libreactnative(?:jni)?\.so', 3), ('file', r'assets/index\.android\.bundle', 2), ('dex', 'Lcom/facebook/react/', 2)],
    'Unity': [('file', r'lib/[^/]+/libunity\.so', 3), ('file', r'assets/bin/Data/.+', 2), ('dex', 'Lcom/unity3d/player/', 2)],
    '.NET / Xamarin / MAUI': [('file', r'lib/[^/]+/libmonodroid\.so', 3), ('file', r'(?:assets/)?assemblies/.+\.(?:dll|blob)', 2), ('file', r'lib/[^/]+/libassemblies\..+\.so', 2), ('dex', 'Lmono/android/', 2)],
    'Cordova': [('file', r'assets/www/cordova\.js', 3), ('dex', 'Lorg/apache/cordova/', 2)],
    'Capacitor': [('file', r'assets/capacitor\.config\.json', 3), ('dex', 'Lcom/getcapacitor/', 2)],
    'NativeScript': [('file', r'lib/[^/]+/libNativeScript\.so', 3), ('dex', 'Lcom/tns/Runtime;', 2)],
}
COMPONENTS = {
    'Hermes': [('file', r'lib/[^/]+/libhermes\.so', 3)],
    'IL2CPP': [('file', r'lib/[^/]+/libil2cpp\.so', 3)],
    'Kotlin runtime / metadata': [('dex', 'Lkotlin/Metadata;', 2)],
    'Jetpack Compose': [('dex', 'Landroidx/compose/runtime/', 2)],
}
MAX_APK = 1024 * 1024 * 1024
MAX_DEX = 128 * 1024 * 1024
MAX_TOTAL_DEX = 256 * 1024 * 1024


class DetectionError(ValueError):
    pass


def _match(rules, names, dex_hits):
    results = []
    for name, signatures in rules.items():
        score, evidence = 0, []
        for kind, pattern, weight in signatures:
            matches = ([p for p in names if re.fullmatch(pattern, p)]
                       if kind == 'file' else dex_hits.get(pattern, []))
            if matches:
                score += weight
                evidence.append({'kind': kind, 'signature': pattern, 'files': matches[:8]})
        if evidence:
            results.append({'name': name, 'confidence': 'high' if score >= 5 else 'medium' if score >= 3 else 'low',
                            'evidence': evidence})
    return results


def detect_apk(path):
    """Return a JSON-compatible report; never extract or execute APK contents."""
    path = Path(path)
    warnings = []
    try:
        if path.stat().st_size > MAX_APK:
            raise DetectionError('APK превышает лимит 1 GiB.')
        with ZipFile(path) as apk:
            entries = apk.infolist()
            names = sorted(set(x.filename for x in entries if not x.is_dir()))
            if 'AndroidManifest.xml' not in names:
                raise DetectionError('В архиве нет AndroidManifest.xml: ожидается APK, а не AAB/APKS/XAPK.')
            if len(entries) != len(set(x.filename for x in entries)):
                raise DetectionError('Архив содержит повторяющиеся пути.')
            dex_files = [x for x in entries if re.fullmatch(r'classes(?:[2-9]|[1-9][0-9]+)?\.dex', x.filename)]
            patterns = {p for rules in (RULES, COMPONENTS) for sigs in rules.values() for k, p, _ in sigs if k == 'dex'}
            hits = {}
            valid_dex = []
            total = 0
            for entry in dex_files:
                if entry.file_size > MAX_DEX or total + entry.file_size > MAX_TOTAL_DEX:
                    warnings.append(f'{entry.filename}: пропущен из-за лимита чтения DEX; результат неполный.')
                    continue
                total += entry.file_size
                data = apk.read(entry)
                if not (len(data) >= 112 and data[:4] == b'dex\n' and data[4:7].isdigit() and data[7] == 0):
                    warnings.append(f'{entry.filename}: некорректный заголовок DEX, анализ пропущен.')
                    continue
                valid_dex.append(entry.filename)
                for pattern in patterns:
                    if pattern.encode() in data:
                        hits.setdefault(pattern, []).append(entry.filename)
            frameworks = _match(RULES, names, hits)
            components = _match(COMPONENTS, names, hits)
            if not dex_files:
                warnings.append('DEX отсутствует: возможен split APK; анализируйте также base APK и остальные splits.')
            warnings.append('Эвристический анализ: признаки могут принадлежать SDK или встроенному модулю. Обфускация и split APK снижают полноту.')
            profile = build_profile(apk, names, valid_dex, frameworks, components)
            return {'schema_version': 2, 'apk': str(path.resolve()),
                    **profile,
                    'status': 'detected' if frameworks else 'unknown',
                    'frameworks': frameworks, 'components': components,
                    'dex_files': [x.filename for x in dex_files],
                    'abis': sorted({p.split('/')[1] for p in names if re.fullmatch(r'lib/[^/]+/[^/]+\.so', p)}),
                    'warnings': warnings}
    except (OSError, BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
        raise DetectionError(f'Не удалось прочитать APK: {exc}') from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description='Определение технологий Android-приложения по APK, без запуска и загрузки в сеть.')
    parser.add_argument('apk', type=Path)
    parser.add_argument('--json', action='store_true', help='JSON в stdout')
    args = parser.parse_args(argv)
    try:
        report = detect_apk(args.apk)
    except DetectionError as exc:
        print(json.dumps({'error': str(exc)}, ensure_ascii=False) if args.json else f'Ошибка: {exc}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"APK: {report['apk']}")
        if not report['frameworks']:
            print('Фреймворк не определён. Возможен обычный Android (Java/Kotlin), но это не доказано.')
        for group in ('frameworks', 'components'):
            for finding in report[group]:
                print(f"{finding['name']} — уверенность: {finding['confidence']}")
                for evidence in finding['evidence']:
                    print(f"  {evidence['signature']}: {', '.join(evidence['files'])}")
        for warning in report['warnings']:
            print(f'Примечание: {warning}')
        print('\nЯзыки по компонентам:')
        for item in report['languages']:
            print(f"  {item['name']} [{item['confidence']}]: {item['limitation']}")
        print(report['language_summary'])
        print('\nПлан декомпиляции:')
        for route in report['decompilation_plan']:
            print(f"  {route['kind']} [{route['status']}] → {', '.join(route['tools'])}")
            print(f"    Вход: {', '.join(route['inputs']) or 'не найден'}")
            print(f"    Результат: {route['expected_output']}")
            for requirement in route['requirements']:
                print(f'    Условие: {requirement}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
