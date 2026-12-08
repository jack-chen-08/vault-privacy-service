"""数据模型。

设计要点（对应验收标准）：
- vault_tokens 表只存 blind_index(HMAC) + ciphertext(AES-GCM) + key_version，
  任何明文都不落库，直查表找不到原文。
- audit_log 为哈希链：row_hash = sha256(prev_hash || canonical(payload))，
  verify() 可定位首个被篡改的 seq。
- retention_records 记录每个敏感资源的到期与删除动作，支持可注入时钟的清理。
- role_bindings 表达 用户 × 角色 × 城市/站点 的作用域。
"""
from __future__ import annotations

import datetime as dt
from typing import Optional

from sqlalchemy import (
    DateTime, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint, Index
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class VaultToken(Base):
    __tablename__ = "vault_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    subject_type: Mapped[str] = mapped_column(String(32), nullable=False)
    blind_index: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    city: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    station: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False)
    deleted_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint("subject_type", "blind_index", name="uq_token_type_index"),
        Index("ix_token_city", "city"),
    )


class AuditEntry(Base):
    __tablename__ = "audit_log"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    ts: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)  # allow / deny
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class RetentionRecord(Base):
    __tablename__ = "retention_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_id: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_days: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False)
    deleted_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    cleanup_run_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)


class RoleBinding(Base):
    __tablename__ = "role_bindings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    subject: Mapped[str] = mapped_column(String(64), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    city_scope: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)   # None = 全域
    station_scope: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        UniqueConstraint("subject", "role", "city_scope", "station_scope",
                         name="uq_role_binding"),
    )


class StationSlot(Base):
    """共享基座：每站点每时段可预约名额（租户隔离行）。"""
    __tablename__ = "station_slots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    city: Mapped[str] = mapped_column(String(32), nullable=False)
    station: Mapped[str] = mapped_column(String(64), nullable=False)
    slot: Mapped[str] = mapped_column(String(32), nullable=False)   # 如 2026-12-10T09:00
    capacity: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    remaining: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (
        UniqueConstraint("city", "station", "slot", name="uq_slot"),
    )
