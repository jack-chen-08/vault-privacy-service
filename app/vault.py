"""字段级加密保管库：tokenize / detokenize。

- 盲索引：HMAC-SHA256(index_key, normalize(value))，用于等值查重与检索，不可逆。
- 密文：AES-256-GCM，随机 12 字节 nonce 前置，AAD 绑定 subject_type，
  防止把手机号密文当身份证密文复用。
- 库中只有 blind_index + ciphertext + key_version，查表拿不到明文。
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import VaultToken
from .kms import KeyRing

SUBJECT_TYPES = {
    "phone", "id_card", "bank_card", "email", "name", "address", "plate", "passport",
}


def normalize(subject_type: str, value: str) -> str:
    v = value.strip()
    if subject_type in {"phone", "id_card", "bank_card", "plate", "passport"}:
        v = "".join(ch for ch in v if ch.isalnum()).upper()
    elif subject_type == "email":
        v = v.lower()
    elif subject_type == "name":
        v = "".join(v.split())
    elif subject_type == "address":
        v = "".join(v.split())
    return v


@dataclass
class TokenResult:
    token_id: int
    blind_index: str
    created: bool


class VaultService:
    def __init__(self, keyring: KeyRing, active_version: int = 1,
                 now_fn=None, retention_days: int = 180) -> None:
        self.keyring = keyring
        self.active_version = active_version
        self.now_fn = now_fn or (lambda: dt.datetime.utcnow())
        self.retention_days = retention_days

    # ---- 内部 ----
    def _blind_index(self, subject_type: str, normalized: str) -> str:
        msg = f"{subject_type}:{normalized}".encode("utf-8")
        return hmac.new(self.keyring.index_key, msg, hashlib.sha256).hexdigest()

    def _encrypt(self, subject_type: str, plaintext: str, version: int) -> bytes:
        aead = AESGCM(self.keyring.data_key(version))
        nonce = os.urandom(12)
        ct = aead.encrypt(nonce, plaintext.encode("utf-8"), subject_type.encode("utf-8"))
        return nonce + ct

    def _decrypt(self, subject_type: str, blob: bytes, version: int) -> str:
        aead = AESGCM(self.keyring.data_key(version))
        nonce, ct = blob[:12], blob[12:]
        return aead.decrypt(nonce, ct, subject_type.encode("utf-8")).decode("utf-8")

    # ---- 对外 ----
    def tokenize(self, session: Session, subject_type: str, value: str,
                 city: str, station: Optional[str] = None) -> TokenResult:
        if subject_type not in SUBJECT_TYPES:
            raise ValueError(f"unsupported subject_type: {subject_type}")
        if not value or not value.strip():
            raise ValueError("empty value")
        norm = normalize(subject_type, value)
        idx = self._blind_index(subject_type, norm)

        existing = session.execute(
            select(VaultToken).where(
                VaultToken.subject_type == subject_type,
                VaultToken.blind_index == idx,
                VaultToken.deleted_at.is_(None),
            )
        ).scalar_one_or_none()
        if existing is not None:
            return TokenResult(existing.id, existing.blind_index, created=False)

        token = VaultToken(
            subject_type=subject_type,
            blind_index=idx,
            ciphertext=self._encrypt(subject_type, value, self.active_version),
            key_version=self.active_version,
            city=city,
            station=station,
            created_at=self.now_fn(),
        )
        session.add(token)
        session.flush()
        return TokenResult(token.id, token.blind_index, created=True)

    def get(self, session: Session, token_id: int) -> Optional[VaultToken]:
        return session.get(VaultToken, token_id)

    def detokenize(self, session: Session, token: VaultToken) -> str:
        """仅解密，不做权限判断（权限由调用方先判）。"""
        return self._decrypt(token.subject_type, token.ciphertext, token.key_version)

    def rotate_key(self, session: Session) -> dict:
        """轮换数据密钥：新写入用新版本，旧密文按 key_version 继续可解。"""
        new_v = self.keyring.rotate()
        self.active_version = new_v
        return {"active_version": new_v, "versions": self.keyring.versions()}
