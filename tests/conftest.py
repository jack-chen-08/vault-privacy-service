import datetime as dt
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings          # noqa: E402
from app.main import create_app          # noqa: E402


class Clock:
    """可注入时钟：测试保留期时不依赖真实时间流逝。"""

    def __init__(self, start: dt.datetime):
        self.now = start

    def __call__(self) -> dt.datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now = self.now + dt.timedelta(**kwargs)


@pytest.fixture
def clock() -> Clock:
    return Clock(dt.datetime(2026, 1, 1, 9, 0, 0))


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{tmp_path / 'vault.db'}",
        master_key_b64="",
        keyring_path=str(tmp_path / "keyring.json"),
        active_key_version=1,
        retention_days=180,
        audit_genesis="0" * 64,
    )


@pytest.fixture
def master_key() -> bytes:
    return os.urandom(32)


@pytest.fixture
def app(settings, master_key, clock):
    return create_app(settings=settings, master_key=master_key,
                      now_fn=clock, seed_demo=True)


@pytest.fixture
def client(app) -> TestClient:
    return TestClient(app)


# 常用主体
ADMIN = {"X-Subject": "admin"}
OPS_ZJ = {"X-Subject": "ops-zj"}
OPS_GZ = {"X-Subject": "ops-gz"}
SUPPORT = {"X-Subject": "support-1"}
AUDITOR = {"X-Subject": "auditor-1"}
PARTNER = {"X-Subject": "partner-1"}
