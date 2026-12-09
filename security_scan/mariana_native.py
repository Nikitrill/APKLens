"""Run Meta's CLI and retain its combined console stream and output files."""
import os
import shutil
import time
from pathlib import Path


def scan(output, apk):
    from decompile import run_tool

    result = dict(id='mariana', name='Mariana Trench', status='skipped',
                  findings=[], checks=[], limitations=[])
    if not apk:
        result['limitations'].append('Для анализа DEX требуется исходный APK.')
        return result
    executable = shutil.which('mariana-trench')
    jar = Path(os.environ.get('MARIANA_ANDROID_JAR', '/opt/mariana/android.jar'))
    if not executable or not jar.is_file():
        result.update(status='failed', limitations=['Недоступен CLI Mariana Trench или системный android.jar.'])
        return result

    output = Path(output).resolve()
    sources = output / 'java' / 'sources'
    if not sources.is_dir():
        result['limitations'].append('JADX не создал каталог исходников. Привязка к Java-файлам недоступна.')
        sources = output.parent / 'mariana-empty-sources'
        sources.mkdir(exist_ok=True)
    artifacts = output / 'security' / 'mariana-trench'
    artifacts.mkdir(parents=True, exist_ok=True)
    console = artifacts / 'console.log'
    argv = [executable, '--apk-path', str(Path(apk).resolve()),
            '--system-jar-configuration-path', str(jar.resolve()),
            '--source-root-directory', str(sources), '--repository-root-directory', str(sources),
            '--output-directory', str(artifacts)]
    status, code = run_tool(argv, console, output.parent, time.monotonic() + 1800, 1800)
    result.update(status='completed' if status == 'success' else 'failed', exit_code=code,
                  console=console.read_bytes().decode('utf-8', errors='replace') if console.exists() else '')
    if status != 'success':
        result['limitations'].append(f'Mariana Trench: {status}, код завершения {code}.')
    return result
