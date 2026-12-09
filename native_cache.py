"""Reusable successful native exports; shared by jobs, bounded by age and size."""
import hashlib
import json
import os
import shutil
import tempfile
import time
import threading
from functools import wraps
from pathlib import Path

_lock = threading.RLock()


def synchronized(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        with _lock:
            return function(*args, **kwargs)
    return wrapped


def cache_root():
    configured = os.environ.get('GHIDRA_CACHE_DIR')
    if configured == 'off':
        return None
    return Path(configured) if configured else Path(os.environ.get('DATA_DIR', str(Path(__file__).parent / 'local-data'))) / 'native-cache'


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def key_for(binary, launcher, script, settings):
    launcher = Path(launcher).resolve()
    properties = launcher.parent.parent / 'Ghidra/application.properties'
    # Do not reuse results when the actual tool installation cannot be identified.
    if not properties.is_file() or not launcher.is_file():
        return None
    signature = dict(schema=1, binary=digest(binary), filename=Path(binary).name,
                     ghidra=digest(properties), launcher=digest(launcher), exporter=digest(script), settings=settings)
    return hashlib.sha256(json.dumps(signature, sort_keys=True).encode()).hexdigest()


@synchronized
def restore(root, key, destination):
    if root is None or key is None:
        return False
    source = root / key
    try:
        meta = json.loads((source / 'cache.json').read_text())
        for name in ('code.c', 'code.c.json'):
            if digest(source / name) != meta[name]:
                return False
        summary = json.loads((source / 'code.c.json').read_text())
        if summary.get('failed') != 0 or summary.get('analysis_timed_out', True) or not summary.get('exported'):
            return False
        destination.mkdir(parents=True, exist_ok=True)
        for name in ('code.c', 'code.c.json'):
            shutil.copyfile(source / name, destination / name)
        os.utime(source, None)
        return True
    except (OSError, ValueError, KeyError):
        return False


@synchronized
def save(root, key, source):
    if root is None or key is None:
        return
    root.mkdir(parents=True, exist_ok=True)
    # An entry becomes visible only after all files and checksums have been written.
    with tempfile.TemporaryDirectory(prefix='pending-', dir=root) as temporary:
        folder = Path(temporary)
        hashes = {}
        for name in ('code.c', 'code.c.json'):
            shutil.copyfile(source / name, folder / name)
            hashes[name] = digest(folder / name)
        (folder / 'cache.json').write_text(json.dumps(hashes))
        if not (root / key).exists():
            try:
                folder.rename(root / key)
            except FileExistsError:
                pass


@synchronized
def prune(root, max_bytes=2 * 1024**3, max_age=30 * 86400):
    if root is None or not root.exists():
        return
    entries = []
    for path in root.iterdir():
        if path.is_dir() and len(path.name) == 64 and all(c in '0123456789abcdef' for c in path.name):
            entries.append((path.stat().st_mtime, sum(p.stat().st_size for p in path.iterdir() if p.is_file()), path))
    total = sum(size for _, size, _ in entries)
    for modified, size, path in sorted(entries):
        if time.time() - modified > max_age or total > max_bytes:
            shutil.rmtree(path)
            total -= size
