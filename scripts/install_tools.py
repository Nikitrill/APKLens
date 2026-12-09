"""Download pinned official releases at image build time (also usable locally)."""
import hashlib
import os
import sys
import urllib.request
from pathlib import Path
from zipfile import ZipFile

TOOLS = [
    ('jadx', 'https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip',
     '545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974'),
    ('apktool.jar', 'https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar',
     'dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423'),
    ('ghidra', 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.3_build/ghidra_12.1.3_PUBLIC_20260817.zip',
     '93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54'),
]


def install(root, only=None):
    root.mkdir(parents=True, exist_ok=True)
    for name, url, digest in TOOLS:
        if only and name not in only:
            continue
        destination = root / name
        if destination.exists():
            continue
        download = root / (name + '.download')
        print('Downloading', name, flush=True)
        with urllib.request.urlopen(url, timeout=120) as src, download.open('wb') as out:
            while chunk := src.read(1024 * 1024):
                out.write(chunk)
        with download.open('rb') as source:
            if hashlib.file_digest(source, 'sha256').hexdigest() != digest:
                raise ValueError('Checksum mismatch: ' + name)
        if name.endswith('.jar'):
            download.rename(destination)
        else:
            with ZipFile(download) as archive:
                if name == 'jadx':
                    archive.extractall(destination)
                else:
                    archive.extractall(root)
                    (root / 'ghidra_12.1.3_PUBLIC').rename(destination)
            # Python ZipFile does not retain executable permissions.
            for path in destination.rglob('*'):
                if path.is_file() and (path.suffix == '.sh' or 'bin' in path.parts or 'support' in path.parts or 'os' in path.parts):
                    path.chmod(0o755)
            download.unlink()


if __name__ == '__main__':
    install(Path(sys.argv[1] if len(sys.argv) > 1 else '/opt'), sys.argv[2:] or None)
