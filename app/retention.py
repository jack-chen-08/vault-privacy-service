"""保留期与删除：时钟可注入（now_fn），便于测试「到期即清、未到期不动」。"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit import AuditLog
from .db import RetentionRecord, VaultToken


def register(session: Session, resource_type: str, resource_id: int,
             policy_days: int, created_at: dt.datetime) -> RetentionRecord:
    rec = RetentionRecord(
        resource_type=resource_type,
        resource_id=resource_id,
        policy_days=policy_days,
        created_at=created_at,
        expires_at=created_at + dt.timedelta(days=policy_days),
    )
    session.add(rec)
    session.flush()
    return rec


def run_cleanup(session: Session, *, now: dt.datetime, audit: AuditLog,
                actor: str = "system:retention",
                run_id: Optional[str] = None) -> dict:
    """扫描到期资源，物理清空密文并置 deleted_at，同时写审计。

    骨架阶段采用「密文置空 + 标记删除」：数据库中不再保留任何可解密材料，
    行本身保留以便审计对账（可选 hard delete 由 CASCADE 策略控制）。
    """
    run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
    due = session.execute(
        select(RetentionRecord).where(
            RetentionRecord.deleted_at.is_(None),
            RetentionRecord.expires_at <= now,
        ).order_by(RetentionRecord.id.asc())
    ).scalars().all()

    deleted = 0
    for rec in due:
        if rec.resource_type == "vault_token":
            token = session.get(VaultToken, rec.resource_id)
            if token is not None and token.deleted_at is None:
                token.deleted_at = now
                token.ciphertext = b""       # 密文擦除，不可再解
                token.blind_index = f"deleted:{token.id}"
            rec.deleted_at = now
            rec.cleanup_run_id = run_id
            deleted += 1
            audit.append(session, actor=actor, action="retention_delete",
                         resource=f"{rec.resource_type}:{rec.resource_id}",
                         outcome="allow", ts=now,
                         detail={"run_id": run_id, "policy_days": rec.policy_days,
                                 "expires_at": rec.expires_at.isoformat()})
    session.flush()
    return {"run_id": run_id, "scanned": len(due), "deleted": deleted, "now": now.isoformat()}
