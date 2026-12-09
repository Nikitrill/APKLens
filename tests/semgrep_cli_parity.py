"""Opt-in real CLI comparison: SEMGREP_BIN=/path/to/semgrep python tests/semgrep_cli_parity.py."""
import json
import os
from pathlib import Path
import subprocess
import shutil
import atexit
import tempfile
from security_scan import semgrep_runtime as runtime

temporary = tempfile.TemporaryDirectory(prefix='apk-lens-parity-')
atexit.register(temporary.cleanup)
root = Path(temporary.name) / 'output'
shutil.copytree(Path(__file__).parent / 'fixtures/semgrep', root)
binary = os.environ.get('SEMGREP_BIN', 'semgrep')
result = runtime.scan(root, binary)
assert result['status'] == 'completed', result
rules = {r['id'] for r in json.loads(runtime.RULES.read_text())['rules']}
assert {r['check_id'] for r in result['report']['results']} == rules
assert not any(r['path'].endswith('Safe.java') for r in result['report']['results'])
with tempfile.TemporaryDirectory() as home:
    cli = subprocess.run(runtime.command(['java'], binary), cwd=root, capture_output=True, text=True,
        env=dict(os.environ, HOME=home, XDG_CONFIG_HOME=home, SEMGREP_SEND_METRICS='off', SEMGREP_ENABLE_VERSION_CHECK='0', NO_COLOR='1'))
assert cli.returncode == 0, cli.stderr
original = json.loads(cli.stdout)
for field in ('version', 'results', 'errors', 'paths'):
    assert result['report'][field] == original[field], field
assert json.loads(result['raw_json']) == result['report']
print(f'Semgrep CLI parity passed: {len(rules)} rules, {len(original["results"])} findings; safe fixture clean.')

(root / 'java/Large.java').write_bytes(b'x' * 10_000_001)
partial = runtime.scan(root, binary)
assert partial['status'] == 'partial', partial
assert partial['report']['paths']['skipped']
print('Oversized file correctly reported as partial.')
