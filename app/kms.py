"""KMS 适配层。

骨架阶段用「环境变量主密钥 + HKDF 派生」的文件式 KeyRing 实现，
接口与云 KMS（阿里云 KMS / AWS KMS）对齐：
  - 只暴露 data_key(version) 与 rotate()，业务层不接触主密钥；
  - 密钥版本化，旧版本可继续解密，新写入用 active_version；
  - 盲索引密钥固定派生（不随轮换变化），否则历史去重会失效。
"""
from __future__ import annotations

import base64
import json
import os
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _derive(master: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(master)


class KeyRing:
    """版本化数据密钥环。主密钥不落盘，只在内存中派生。"""

    def __init__(self, master_key: bytes, path: Optional[str] = None) -> None:
        if len(master_key) < 16:
            raise ValueError("master key too short (>=16 bytes required)")
        self._master = master_key
        self._path = path
        self._index_key = _derive(master_key, b"vault-index-key-v1")
        self._versions: set[int] = {1}
        if path and os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            for v in data.get("versions", [1]):
                self._versions.add(int(v))
        self._data_keys: dict[int, bytes] = {
            v: _derive(master_key, b"vault-data-key-v%d" % v) for v in self._versions
        }

    @property
    def index_key(self) -> bytes:
        return self._index_key

    def data_key(self, version: int) -> bytes:
        if version not in self._data_keys:
            raise KeyError(f"unknown key version {version}")
        return self._data_keys[version]

    def versions(self) -> list[int]:
        return sorted(self._data_keys)

    def rotate(self) -> int:
        new_v = max(self._data_keys) + 1
        self._data_keys[new_v] = _derive(self._master, b"vault-data-key-v%d" % new_v)
        self._versions.add(new_v)
        self._save()
        return new_v

    def _save(self) -> None:
        if not self._path:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self._path)), exist_ok=True)
        with open(self._path, "w", encoding="utf-8") as fh:
            json.dump({"versions": sorted(self._data_keys)}, fh)


def load_master_key(b64_value: str) -> bytes:
    """从 base64 环境变量读取主密钥；未配置时拒绝启动（不静默生成弱密钥）。"""
    if not b64_value:
        raise RuntimeError(
            "VAULT_MASTER_KEY 未配置。请注入 base64 编码的 32 字节主密钥，"
            "例如：export VAULT_MASTER_KEY=$(python3 -c "
            "'import os,base64;print(base64.b64encode(os.urandom(32)).decode())')"
        )
    return base64.b64decode(b64_value)
