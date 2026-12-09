"""Bounded XAPK unpacking into unmodified APKs for the existing pipeline."""
import shutil
import stat
import zlib
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile

from detector import DetectionError

MAX_MEMBER = 1024**3
MAX_EXPANDED = 5 * 1024**3
MAX_ENTRIES = 100000
MAX_PACKAGES = 1000


def supported(filename):
    return filename.lower().endswith(('.apk', '.xapk'))


def prepare(path, filename, destination, *, max_bytes=None):
    """Return (source path, staged APK) pairs and container metadata by source path."""
    path, destination = Path(path), Path(destination)
    if not filename.lower().endswith('.xapk'):
        return [(filename, path)], {}
    try:
        with ZipFile(path) as bundle:
            entries = bundle.infolist()
            if len(entries) > MAX_ENTRIES:
                raise DetectionError('XAPK содержит слишком много файлов (лимит 100 000).')
            seen, packages = set(), []
            for entry in entries:
                name = entry.filename
                parts = PurePosixPath(name)
                mode = stat.S_IFMT(entry.external_attr >> 16)
                if (not name or '\\' in name or ':' in name or '\x00' in name
                        or parts.is_absolute() or any(p in ('', '.', '..') for p in name.rstrip('/').split('/'))
                        or str(parts) in seen or mode not in (0, stat.S_IFREG, stat.S_IFDIR)
                        or entry.flag_bits & 1):
                    raise DetectionError('XAPK содержит небезопасные, повторяющиеся или зашифрованные записи.')
                seen.add(str(parts))
                if not entry.is_dir() and name.lower().endswith('.apk'):
                    packages.append(entry)
            if not packages:
                raise DetectionError('В XAPK нет APK-файлов.')
            if len(packages) > MAX_PACKAGES:
                raise DetectionError('В XAPK допускается до 1000 APK.')
            if any(not e.file_size or e.file_size > MAX_MEMBER for e in packages):
                raise DetectionError('APK внутри XAPK пустой или превышает лимит 1 GiB.')
            expanded = sum(e.file_size for e in packages)
            if expanded > min(MAX_EXPANDED, max_bytes if max_bytes is not None else MAX_EXPANDED):
                raise DetectionError('APK внутри XAPK превышают лимит распаковки 5 GiB.')
            if shutil.disk_usage(path.parent).free < expanded + 2 * 1024**3:
                raise OSError('Недостаточно места на диске для распаковки XAPK.')
            # Prefer conventional base names without interpreting untrusted manifest.json.
            packages.sort(key=lambda e: (PurePosixPath(e.filename).name.lower() not in ('base.apk', 'base-master.apk'), e.filename))
            destination.mkdir(parents=True, exist_ok=True)
            files, metadata = [], {}
            for index, entry in enumerate(packages):
                target = destination / f'{index}.apk'
                size = 0
                with bundle.open(entry) as source, target.open('wb') as output:
                    while chunk := source.read(1024 * 1024):
                        size += len(chunk)
                        if size > MAX_MEMBER or size > entry.file_size:
                            raise DetectionError('APK внутри XAPK превышает допустимый размер.')
                        output.write(chunk)
                with ZipFile(target) as apk:
                    if 'AndroidManifest.xml' not in apk.namelist():
                        raise DetectionError('Файл внутри XAPK не является APK: ' + entry.filename[:200])
                source_path = filename + '/' + entry.filename
                files.append((source_path, target))
                metadata[source_path] = dict(format='xapk', filename=filename, member=entry.filename,
                                            apk_count=len(packages),
                                            ignored_files=sum(not e.is_dir() for e in entries) - len(packages))
            return files, metadata
    except (BadZipFile, RuntimeError, NotImplementedError, EOFError, zlib.error) as exc:
        raise DetectionError('Не удалось прочитать XAPK или вложенный APK: повреждённый либо неподдерживаемый архив.') from exc
