"""AC-4：哈希链完整性校验与篡改定位。"""
from __future__ import annotations

from sqlalchemy import text

from tests.conftest import ADMIN, AUDITOR, OPS_GZ


def _make_entries(client):
    r = client.post("/v1/tokens", headers=ADMIN,
                    json={"subject_type": "phone", "value": "13812348000",
                          "city": "湛江"})
    tok = r.json()
    client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=ADMIN)
    client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=OPS_GZ)  # deny
    return tok


def test_chain_ok_after_normal_ops(client):
    _make_entries(client)
    r = client.get("/v1/audit/verify", headers=AUDITOR)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["first_bad_seq"] is None
    assert body["checked"] >= 3


def test_tamper_detail_detected_and_localized(client, app):
    _make_entries(client)
    with app.state.engine.begin() as conn:
        row = conn.execute(text("SELECT seq, detail FROM audit_log ORDER BY seq LIMIT 2")).fetchall()
        target_seq = row[1][0]
        conn.execute(text("UPDATE audit_log SET detail=:d WHERE seq=:s"),
                     {"d": '{"tampered":true}', "s": target_seq})

    r = client.get("/v1/audit/verify", headers=AUDITOR)
    body = r.json()
    assert body["ok"] is False
    assert body["first_bad_seq"] == target_seq


def test_tamper_actor_detected(client, app):
    _make_entries(client)
    with app.state.engine.begin() as conn:
        first_seq = conn.execute(text("SELECT MIN(seq) FROM audit_log")).scalar()
        conn.execute(text("UPDATE audit_log SET actor='ghost' WHERE seq=:s"),
                     {"s": first_seq})
    body = client.get("/v1/audit/verify", headers=AUDITOR).json()
    assert body["ok"] is False and body["first_bad_seq"] == first_seq


def test_deleting_a_row_breaks_chain(client, app):
    _make_entries(client)
    with app.state.engine.begin() as conn:
        seqs = [r[0] for r in conn.execute(
            text("SELECT seq FROM audit_log ORDER BY seq")).fetchall()]
        conn.execute(text("DELETE FROM audit_log WHERE seq=:s"), {"s": seqs[1]})
    body = client.get("/v1/audit/verify", headers=AUDITOR).json()
    assert body["ok"] is False
    assert body["first_bad_seq"] == seqs[0] + 1


def test_chain_restart_continues(client, app):
    _make_entries(client)
    before = app.state.SessionLocal
    with before() as db:
        from app.db import AuditEntry
        n_before = db.query(AuditEntry).count()
    client.post("/v1/tokens", headers=ADMIN,
                json={"subject_type": "email", "value": "a@b.com", "city": "湛江"})
    with before() as db:
        assert db.query(AuditEntry).count() == n_before + 1
    assert client.get("/v1/audit/verify", headers=AUDITOR).json()["ok"] is True
