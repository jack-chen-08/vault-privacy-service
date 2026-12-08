"""集中配置：全部来自环境变量，便于容器化与测试注入。"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: os.getenv(
        "DATABASE_URL", "sqlite:///./data/vault.db"))
    # 主密钥：base64(32 bytes)。生产由 KMS 注入，骨架阶段由环境变量注入。
    master_key_b64: str = field(default_factory=lambda: os.getenv("VAULT_MASTER_KEY", ""))
    keyring_path: str = field(default_factory=lambda: os.getenv(
        "VAULT_KEYRING_PATH", "./data/keyring.json"))
    active_key_version: int = field(default_factory=lambda: _env_int("VAULT_KEY_VERSION", 1))
    retention_days: int = field(default_factory=lambda: _env_int("VAULT_RETENTION_DAYS", 180))
    # 审计链根哈希（创世值），换库不换链时由运维显式给定
    audit_genesis: str = field(default_factory=lambda: os.getenv(
        "VAULT_AUDIT_GENESIS", "0" * 64))


def get_settings() -> Settings:
    return Settings()
