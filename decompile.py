"""Static decompilation pipeline. Tools inspect bytes; APK code is never executed."""
import json
import logging
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, CancelledError
import native_cache
from security_scan.concurrency import resource_lock
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile
from security_scan import scan as scan_security
from security_scan.engine import NOTICE as SECURITY_NOTICE
from security_scan.rules import NAMES as SECURITY_NAMES, REFERENCES as SECURITY_REFERENCES

MAX_EXPANDED = 4 * 1024**3
MAX_OUTPUT = 8 * 1024**3
MAX_ENTRIES = 100000
TOOL_TIMEOUT = 600
JOB_TIMEOUT = 7200


def safe_extract(apk, destination):
    """Validate the complete directory before handing the APK to any parser."""
    with ZipFile(apk) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES or sum(x.file_size for x in entries) > MAX_EXPANDED:
            raise ValueError('Распакованный APK превышает лимит 4 GiB или 100 000 файлов.')
        seen = set()
        for entry in entries:
            path = PurePosixPath(entry.filename)
            mode = entry.external_attr >> 16
            if (not entry.filename or '\\' in entry.filename or ':' in entry.filename
                    or path.is_absolute() or '..' in path.parts or str(path) in ('', '.')
                    or str(path) in seen or (stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR))):
                raise ValueError('APK содержит небезопасные или повторяющиеся пути.')
            seen.add(str(path))
        destination.mkdir(parents=True, exist_ok=True)
        for entry in entries:
            target = destination / entry.filename
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as src, target.open('wb') as out:
                    shutil.copyfileobj(src, out, 1024 * 1024)


def usage(folder):
    total = 0
    for path in folder.rglob('*'):
        try:
            if path.is_file() and not path.is_symlink():
                total += path.stat().st_size
        except FileNotFoundError:
            pass  # Build tools can atomically replace temporary files.
    return total


def run_tool(argv, log, cwd, deadline, timeout=TOOL_TIMEOUT, *, budget_root=None):
    """No shell; bound runtime, output and process-group lifetime."""
    if ((budget_root or cwd) / '.cancelled').exists():
        raise CancelledError('Анализ удалён')
    if time.monotonic() >= deadline:
        return 'timeout', None
    env = dict(os.environ, HOME=str(cwd / 'home'), JAVA_TOOL_OPTIONS=f'-Xmx2g -Duser.home="{cwd / "home"}"',
               XDG_CONFIG_HOME=str(cwd / 'home/config'), XDG_CACHE_HOME=str(cwd / 'home/cache'),
               DOTNET_CLI_HOME=str(cwd / 'home'), DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1')
    (cwd / 'home').mkdir(exist_ok=True)
    end = min(deadline, time.monotonic() + timeout)
    next_size_check = 0
    log.parent.mkdir(parents=True, exist_ok=True)
    try:
        with log.open('wb') as output:
            process = subprocess.Popen([str(x) for x in argv], stdout=output, stderr=subprocess.STDOUT,
                                       stdin=subprocess.DEVNULL, cwd=cwd, env=env, start_new_session=True)
            try:
                while process.poll() is None:
                    if ((budget_root or cwd) / '.cancelled').exists():
                        raise CancelledError('Анализ удалён')
                    if time.monotonic() > end:
                        return 'timeout', None
                    if log.stat().st_size > 16 * 1024**2 or shutil.disk_usage(cwd).free < 256 * 1024**2:
                        return 'limit_exceeded', None
                    if time.monotonic() >= next_size_check:
                        if usage(budget_root or cwd) > MAX_OUTPUT:
                            return 'limit_exceeded', None
                        next_size_check = time.monotonic() + 10
                    time.sleep(1)
                return ('success' if process.returncode == 0 else 'failed'), process.returncode
            finally:
                # Also terminate descendants left behind by a wrapper process.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
    except FileNotFoundError:
        log.write_text('Инструмент не установлен: ' + str(argv[0]), encoding='utf-8')
        return 'unavailable', None


def package(output, target):
    with ZipFile(target, 'w', ZIP_DEFLATED, compresslevel=1, allowZip64=True) as archive:
        for path in sorted(output.rglob('*')):
            if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(output.resolve()):
                archive.write(path, 'apk-code/' + path.relative_to(output).as_posix())


def decompile(apk, report, work, progress):
    output = work / 'output'
    output.mkdir()
    raw = output / 'payload'
    progress('Проверка и извлечение APK', [])
    safe_extract(apk, raw)
    steps = []
    deadline = time.monotonic() + JOB_TIMEOUT

    def add(tool, status, detail, inputs=None, folder=None):
        steps.append(dict(tool=tool, status=status, detail=detail, inputs=inputs or [], output=folder))
        progress('Декомпиляция: ' + tool, steps)

    def execute(tool, argv, folder, expected, inputs, detail, timeout=TOOL_TIMEOUT):
        progress('Выполняется ' + tool, steps)
        log = output / 'logs' / f'{len(steps):03d}.log'
        status, code = run_tool(argv, log, work, deadline, timeout)
        produced = list((output / folder).rglob(expected)) if (output / folder).is_dir() else []
        if status == 'success' and not produced:
            status = 'no_output'
        elif produced and status != 'success':
            status = 'partial'
        add(tool, status, detail, inputs, folder)
        steps[-1].update(exit_code=code, log=log.relative_to(output).as_posix(), files=len(produced))
        progress('Завершён ' + tool, steps)
        return steps[-1]

    kinds = {r['kind'] for r in report['decompilation_plan']}
    execute('JADX', [os.environ.get('JADX_BIN', '/opt/jadx/bin/jadx'), apk, '-d', output / 'java'],
            'java', '*', report.get('dex_files', []), 'Код и ресурсы JADX с параметрами по умолчанию; вход для APKLeaks.')
    execute('Apktool', ['java', '-jar', os.environ.get('APKTOOL_JAR', '/opt/apktool.jar'),
                        'd', apk, '-o', output / 'android', '-p', work / 'framework', '-j', '2'],
            'android', '*.xml', ['AndroidManifest.xml'], 'XML, ресурсы и smali. Ошибки ресурсов могут оставить частичный результат.')

    for route in report['decompilation_plan']:
        kind = route['kind']
        if kind == 'javascript_text':
            add('JavaScript', 'extracted', 'Текстовые JS-бандлы сохранены без изменения в payload; это не восстановление TypeScript.', route['inputs'], 'payload')
        elif kind == 'managed_assembly':
            for index, filename in enumerate(route['inputs']):
                folder = f'csharp/assembly-{len(steps):03d}-{index}'
                execute('ILSpy', [os.environ.get('ILSPY_BIN', '/opt/ilspy/ilspycmd'), '-p', '-o', output / folder, raw / filename],
                        folder, '*.cs', [filename], 'C#-представление IL. Сжатая сборка, AOT или не-.NET DLL могут не поддерживаться.')
        elif kind in ('hermes_bytecode', 'dotnet_assembly_store', 'dart_payload'):
            add(route['tools'][0], 'unsupported',
                'Специализированный декодер этого формата пока не включён. Исходные файлы сохранены в payload.', route['inputs'], 'payload')
        elif kind == 'dart_aot':
            source = Path(os.environ.get('BLUTTER_SOURCE', '/opt/blutter'))
            revision = (source / 'REVISION').read_text().strip() if (source / 'REVISION').exists() else 'local'
            cache = Path(os.environ.get('BLUTTER_CACHE', '/tmp/apk-lens-blutter')) / revision
            progress('Ожидание общего кэша Blutter', steps)
            with resource_lock(('blutter', str(cache.resolve())), lambda: (work / '.cancelled').exists()):
                if not (cache / 'blutter.py').exists():
                    cache.mkdir(parents=True, exist_ok=True)
                    if source.exists():
                        shutil.copytree(source, cache, dirs_exist_ok=True, ignore=shutil.ignore_patterns('.git'))
                execute('Blutter', [sys.executable, cache / 'blutter.py', raw / 'lib/arm64-v8a', output / 'flutter'],
                        'flutter', '*.txt', route['inputs'],
                        'Dart AOT: asm с символами и объекты Dart. Первый запуск скачивает и собирает Dart. Не исходные .dart-файлы.', timeout=5400)
        elif kind == 'unity_il2cpp':
            add('Unity IL2CPP', 'unsupported', 'Восстановление метаданных через Il2CppDumper пока не включено. Тела нативных методов анализирует Ghidra; это не C#.', route['inputs'], 'payload')

    natives = [p for a in report['artifacts'] if a['format'] == 'ELF' for p in a['files']]
    # One ABI per library; preserve all original binaries in payload.
    priority = {'arm64-v8a': 0, 'x86_64': 1, 'armeabi-v7a': 2, 'x86': 3}
    native_selected = {}
    for filename in sorted(natives, key=lambda p: (priority.get(p.split('/')[1], 9), p)):
        if 'dart_aot' in kinds and Path(filename).name in ('libapp.so', 'libflutter.so'):
            continue  # Flutter's Dart payload is handled by Blutter, not Ghidra.
        native_selected.setdefault(Path(filename).name, filename)
    def setting(name, default, maximum):
        return max(1, min(maximum, int(os.environ.get(name, default))))

    parallelism = setting('GHIDRA_PARALLELISM', '1', 4)
    native_cpus = setting('GHIDRA_CPUS', '2', 16)
    analysis_timeout = setting('GHIDRA_ANALYSIS_TIMEOUT', '240', 3600)
    native_timeout = setting('GHIDRA_TOOL_TIMEOUT', '600', 7200)
    cache = native_cache.cache_root()
    try:
        native_cache.prune(cache)
    except OSError:
        cache = None

    def native_one(index, filename):
        started = time.monotonic()
        folder = f'native/library-{index:03d}'
        target = output / folder / 'code.c'
        project = work / f'ghidra-{index}'
        project.mkdir()
        log = output / 'logs' / f'ghidra-{index:03d}.log'
        launcher = os.environ.get('GHIDRA_HEADLESS', '/opt/ghidra/support/analyzeHeadless')
        settings = dict(cpus=native_cpus, analysis_timeout=analysis_timeout, tool_timeout=native_timeout)
        cache_key = native_cache.key_for(raw / filename, launcher, Path(__file__).parent / 'scripts/ExportCode.java', settings)
        hit = native_cache.restore(cache, cache_key, target.parent)
        if hit:
            status, code = 'success', 0
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text('Результат восстановлен из кэша по SHA-256 библиотеки и настройкам Ghidra.\n')
        else:
            status, code = run_tool([launcher,
                         project, 'apk', '-import', raw / filename, '-scriptPath', Path(__file__).parent / 'scripts',
                         '-postScript', 'ExportCode.java', target, '-analysisTimeoutPerFile', str(analysis_timeout),
                         '-max-cpu', str(native_cpus), '-deleteProject'], log, project, deadline, native_timeout, budget_root=work)
        produced = target.exists() and target.stat().st_size > 0
        if produced and status != 'success':
            status = 'partial'
        elif not produced and status == 'success':
            status = 'no_output'
        result = dict(tool='Ghidra', status=status, inputs=[filename], output=folder,
                      detail='C-подобный псевдокод выбранной ABI. Исходный язык и оригинальные имена могут быть потеряны.',
                      exit_code=code, log=log.relative_to(output).as_posix(), files=int(produced), cache_hit=hit)
        summary = Path(str(target) + '.json')
        if summary.exists():
            result['functions'] = json.loads(summary.read_text())
            if not result['functions']['exported']:
                result['status'] = 'no_output'
            elif result['functions']['failed'] or result['functions'].get('analysis_timed_out', False):
                result['status'] = 'partial'
        elif result['status'] == 'success':
            result['status'] = 'partial'
        if result['status'] == 'success' and not hit:
            try:
                native_cache.save(cache, cache_key, target.parent)
            except OSError:
                pass  # An unavailable cache does not discard an exported result.
        result['duration_seconds'] = round(time.monotonic() - started, 2)
        shutil.rmtree(project, ignore_errors=True)
        return result

    if native_selected:
        progress('Выполняется Ghidra', steps)
        with ThreadPoolExecutor(max_workers=parallelism) as pool:
            futures = [pool.submit(native_one, i, filename) for i, filename in enumerate(native_selected.values())]
            for future in as_completed(futures):
                steps.append(future.result())
                progress('Выполняется Ghidra' if any(not f.done() for f in futures) else 'Завершён Ghidra', steps)
        try:
            native_cache.prune(cache)
        except OSError:
            pass
    extra_abis = [p for p in natives if p not in native_selected.values()
                 and not ('dart_aot' in kinds and Path(p).name in ('libapp.so', 'libflutter.so'))]
    if extra_abis:
        add('ABI selection', 'extracted', 'Для одинаковых имён библиотек выбрана одна ABI; остальные бинарники сохранены в payload.', extra_abis, 'payload')
    has_code = any(s['tool'] in ('JADX', 'ILSpy', 'Ghidra', 'Blutter') and s.get('files', 0) for s in steps) or 'javascript_text' in kinds
    partial = not has_code or any(s['status'] not in ('success', 'extracted') for s in steps)
    result = dict(status='partial' if partial else 'completed', steps=steps,
                  notice='Результат статического анализа, а не оригинальные исходники. Необработанные части перечислены явно.',
                  has_code=has_code)
    report['decompilation'] = result
    progress('Безопасность: анализ декомпилированного кода', steps)
    try:
        security = scan_security(output, lambda stage: progress('Безопасность: ' + stage, steps),
                                 apk=apk, filename=report.get('apk', apk.name))
    except CancelledError:
        raise
    except Exception:
        logging.exception('Static security analysis failed')
        security = dict(version=1, implementation='apk-lens-static/3', notice=SECURITY_NOTICE,
                        coverage={}, duration_seconds=0, engines=[
            dict(id=key, name=name, status='failed', findings=[], checks=[], checks_completed=0,
                 summary={}, duration_seconds=0, reference=SECURITY_REFERENCES[key],
                 limitations=['Анализ не завершён из-за внутренней ошибки. Код сохранён; повторите анализ.'])
            for key, name in SECURITY_NAMES.items()])
    report['security'] = security
    jadx_step = next((s for s in steps if s['tool'] == 'JADX'), None)
    apkleaks_result = next((e for e in security['engines'] if e['id'] == 'apkleaks'), None)
    if jadx_step and jadx_step['status'] != 'success' and apkleaks_result and apkleaks_result['status'] == 'completed':
        apkleaks_result['status'] = 'partial'
        apkleaks_result['limitations'].append('JADX завершился не полностью; APKLeaks проверил доступный вывод.')
    security_dir = output / 'security'
    security_dir.mkdir(exist_ok=True)
    for engine in security['engines']:
        (security_dir / (engine['id'] + '.json')).write_text(
            json.dumps(engine, ensure_ascii=False, indent=2), encoding='utf-8')
        if engine['id'] == 'mobsf' and engine.get('raw_json'):
            (security_dir / 'mobsf-original.json').write_text(engine['raw_json'], encoding='utf-8')
        if engine['id'] == 'semgrep' and engine.get('raw_json'):
            (security_dir / 'semgrep-original.json').write_text(engine['raw_json'], encoding='utf-8')
            (security_dir / 'semgrep-stderr.txt').write_text(engine.get('console', ''), encoding='utf-8')
            from security_scan.semgrep_runtime import RULES as SEMGREP_RULES
            shutil.copyfile(SEMGREP_RULES, security_dir / 'semgrep-android-secrets.yaml')
        if engine['id'] == 'apkleaks' and engine.get('format') == 'apkleaks-native-v1':
            (security_dir / 'apkleaks.txt').write_text(engine.get('console', ''), encoding='utf-8')
            (security_dir / 'apkleaks-results.json').write_text(json.dumps(
                dict(package=engine.get('package', ''), results=engine.get('results', [])),
                ensure_ascii=False, indent=4), encoding='utf-8')
    if any(engine['status'] != 'completed' for engine in security['engines']):
        result['status'] = 'partial'
    (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    (output / 'README.txt').write_text(
        'APK Lens — результаты декомпиляции\n\n'
        'java/ — Java-подобный код JADX; android/ — ресурсы и smali Apktool.\n'
        'csharp/ — C# из IL; native/ — C-подобный псевдокод Ghidra.\n'
        'flutter/ — результат Blutter: asm с символами и объекты Dart, не исходники .dart.\n'
        'payload/ — исходные файлы APK (не декомпилированный код), включая JS и бинарники.\n'
        'logs/ — журналы инструментов; report.json — технологии и результат каждого шага.\n'
        'security/ — отчёты MobSF, APKLeaks, Drozer, Semgrep и Mariana Trench.\n'
        'Статусы и пропуски анализа безопасности: report.json → security.\n'
        'Находки требуют проверки. Оригинальные отчёты могут содержать значения секретов.\n'
        'Папки появляются только при наличии соответствующих результатов.\n'
        'Оригинальный проект, исходные имена и все языки полностью не восстанавливаются.\n\n' +
        '\n'.join(f"{s['tool']}: {s['status']} — {s['detail']}" for s in steps), encoding='utf-8')
    if usage(output) > MAX_OUTPUT:
        raise ValueError('Результат превышает лимит 8 GiB.')
    progress('Упаковка папки с кодом в ZIP', steps)
    archive = work / 'code.zip'
    package(output, archive)
    return result
