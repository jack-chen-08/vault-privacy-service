"""AC-5：可注入时钟的保留期清理，删除后不可解。"""
from __future__ import annotations

from tests.conftest import ADMIN


def _tokenize(client, value="13812348000"):
    r = client.post("/v1/tokens", headers=ADMIN,
                    json={"subject_type": "phone", "value": value, "city": "湛江"})
    assert r.status_code == 200
    return r.json()


def _cleanup(client):
    r = client.post("/v1/retention/cleanup", headers=ADMIN)
    assert r.status_code == 200, r.text
    return r.json()


def test_not_expired_nothing_deleted(client, clock):
    _tokenize(client)
    clock.advance(days=179)
    out = _cleanup(client)
    assert out["deleted"] == 0


def test_expired_is_deleted_and_unreadable(client, clock):
    tok = _tokenize(client)
    clock.advance(days=181)
    out = _cleanup(client)
    assert out["deleted"] == 1
    assert out["run_id"].startswith("run-")

    r = client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=ADMIN)
    assert r.status_code == 404


def test_ciphertext_erased_from_db(client, clock, app):
    tok = _tokenize(client)
    clock.advance(days=200)
    _cleanup(client)
    with app.state.SessionLocal() as db:
        from app.db import VaultToken
        t = db.get(VaultToken, tok["token_id"])
        assert t.ciphertext == b""
        assert t.deleted_at is not None


def test_cleanup_idempotent(client, clock):
    _tokenize(client)
    clock.advance(days=200)
    first = _cleanup(client)
    second = _cleanup(client)
    assert first["deleted"] == 1
    assert second["deleted"] == 0


def test_cleanup_writes_audit(client, clock, app):
    _tokenize(client)
    clock.advance(days=200)
    run = _cleanup(client)
    with app.state.SessionLocal() as db:
        from app.db import AuditEntry
        row = db.query(AuditEntry).filter(
            AuditEntry.action == "retention_delete").one()
        assert run["run_id"] in row.detail


def test_retention_record_written_on_tokenize(client, app):
    tok = _tokenize(client)
    with app.state.SessionLocal() as db:
        from app.db import RetentionRecord
        rec = db.query(RetentionRecord).filter(
            RetentionRecord.resource_id == tok["token_id"]).one()
        assert rec.policy_days == 180
        assert (rec.expires_at - rec.created_at).days == 180
