import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

from .vault_client import VaultClient

ITER = 1000  # the server's minimum is lowered for tests; production enforces 600k


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=tmp_path / "vault.db",
        secret_path=tmp_path / "server.key",
        min_kdf_iterations=ITER,
        argon2_time_cost=1,
        argon2_memory_kib=8192,
    )


@pytest.fixture
def http(settings):
    with TestClient(create_app(settings)) as c:
        yield c


@pytest.fixture
def make_user(http):
    def make(email="priyanshi@example.com", password="correct horse battery staple", login=True):
        u = VaultClient(http, email, password, ITER)
        assert u.register().status_code == 201
        if login:
            assert u.login().status_code == 200
        return u

    return make
