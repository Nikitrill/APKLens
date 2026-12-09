"""Generate fresh credentials before building a downloaded copy (Python 3)."""
import os
import secrets
import string
from hashlib import scrypt
from pathlib import Path
import runpy

root = Path(__file__).resolve().parents[1]
config = root / 'accounts.py'
accounts = runpy.run_path(str(config))['ACCOUNTS']
if any(value[1] for value in accounts.values()):
    raise SystemExit('Accounts already provisioned.')
with os.fdopen(os.open(root / '.env.account-passwords', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as credentials:
    for login, (name, _) in accounts.items():
        password = ''.join(secrets.choice(string.ascii_letters + string.digits + '!@%+-') for _ in range(12))
        salt = secrets.token_hex(16)
        digest = scrypt(password.encode(), salt=salt.encode(), n=32768, r=8, p=1, maxmem=67108864).hex()
        accounts[login] = (name, f'scrypt:32768:8:1${salt}${digest}')
        print(login, password, file=credentials)
# Keep hashes local so a future git add does not publish them.
(root / 'accounts_local.py').write_text('ACCOUNTS = ' + repr(accounts) + '\n')
print('Passwords saved to .env.account-passwords')
