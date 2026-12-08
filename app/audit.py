"""审计哈希链。

row_hash = sha256(prev_hash || canonical_json(payload))
verify() 从 seq=1 顺序重算，遇到首个不一致即返回该 seq —— 可定位篡改行。
同一事务内写入数据与审计（调用方共用 session）。
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import AuditEntry


def canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _hash_row(prev_hash: str, payload: dict) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode("utf-8"))
    h.update(canonical(payload).encode("utf-8"))
    return h.hexdigest()


def _ts_str(ts: dt.datetime) -> str:
    return ts.replace(microsecond=0).isoformat()


class AuditLog:
    def __init__(self, genesis: str = "0" * 64) -> None:
        self.genesis = genesis

    def _last(self, session: Session) -> Optional[AuditEntry]:
        return session.execute(
            select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)
        ).scalar_one_or_none()

    def append(self, session: Session, *, actor: str, action: str, resource: str,
               outcome: str, detail: Optional[dict] = None,
               ts: Optional[dt.datetime] = None) -> AuditEntry:
        last = self._last(session)
        seq = (last.seq + 1) if last else 1
        prev_hash = last.row_hash if last else self.genesis
        ts = (ts or dt.datetime.utcnow()).replace(microsecond=0)
        detail_obj = detail or {}
        payload = {
            "seq": seq,
            "ts": _ts_str(ts),
            "actor": actor,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "detail": detail_obj,
        }
        entry = AuditEntry(
            seq=seq, ts=ts, actor=actor, action=action, resource=resource,
            outcome=outcome, detail=canonical(detail_obj),
            prev_hash=prev_hash, row_hash=_hash_row(prev_hash, payload),
        )
        session.add(entry)
        session.flush()
        return entry

    def verify(self, session: Session) -> dict:
        rows = session.execute(select(AuditEntry).order_by(AuditEntry.seq.asc())).scalars().all()
        prev_hash = self.genesis
        expected_seq = 1
        for row in rows:
            if row.seq != expected_seq:
                # 缺行：首个坏位置是缺失的 seq，而非后继行的 seq
                return {"ok": False, "first_bad_seq": expected_seq,
                        "reason": f"seq gap: expected {expected_seq}, got {row.seq}",
                        "checked": expected_seq - 1}
            if row.prev_hash != prev_hash:
                return {"ok": False, "first_bad_seq": row.seq,
                        "reason": "prev_hash mismatch", "checked": expected_seq - 1}
            payload = {
                "seq": row.seq, "ts": _ts_str(row.ts), "actor": row.actor,
                "action": row.action, "resource": row.resource,
                "outcome": row.outcome, "detail": json.loads(row.detail),
            }
            if _hash_row(prev_hash, payload) != row.row_hash:
                return {"ok": False, "first_bad_seq": row.seq,
                        "reason": "row_hash mismatch", "checked": expected_seq - 1}
            prev_hash = row.row_hash
            expected_seq += 1
        return {"ok": True, "first_bad_seq": None, "checked": len(rows)}
