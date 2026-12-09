"""Log in through the real endpoint using a test-only password hash."""
from unittest.mock import patch
from werkzeug.security import generate_password_hash
from accounts import ACCOUNTS
from webapp import app

TEST_PASSWORD = 'test-fixture'
TEST_HASH = generate_password_hash(TEST_PASSWORD, method='pbkdf2:sha256:1000')


def authenticated_client(login='n.peretyagin'):
    client = app.test_client()
    with patch.dict(ACCOUNTS, {login: (ACCOUNTS[login][0], TEST_HASH)}):
        assert client.post('/login', data=dict(login=login, password=TEST_PASSWORD)).status_code == 200
    return client


def authenticate_browser(page, port):
    cookie = authenticated_client().get_cookie('apk_session')
    page.context.add_cookies([dict(name=cookie.key, value=cookie.value, url=f'http://127.0.0.1:{port}')])
