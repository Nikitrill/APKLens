"""Run scripts/provision_accounts.py before the first build."""
ACCOUNTS = {'n.peretyagin': ('Nikita Peretyagin', ''), 'm.romodin': ('Maksim Romodin', ''), 'm.deniev': ('Майер Дениев', ''), 'i.eremenko': ('Ilya Eremenko', '')}
try:
    from accounts_local import ACCOUNTS
except ModuleNotFoundError:
    pass
