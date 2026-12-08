"""AC-3 / AC-6：跨城市与无权限的解盲必须拒绝，且双写审计。"""
from __future__ import annotations

from tests.conftest import ADMIN, AUDITOR, OPS_GZ, OPS_ZJ, PARTNER, SUPPORT


def _tokenize(client, city="湛江", value="13812348000", headers=ADMIN):
    r = client.post("/v1/tokens", headers=headers,
                    json={"subject_type": "phone", "value": value, "city": city})
    assert r.status_code == 200, r.text
    return r.json()


def test_ops_same_city_can_detokenize(client):
    tok = _tokenize(client, city="湛江")
    r = client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=OPS_ZJ)
    assert r.status_code == 200


def test_ops_other_city_rejected_422(client):
    tok = _tokenize(client, city="湛江")
    r = client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=OPS_GZ)
    assert r.status_code == 422
    assert r.json()["detail"] == "out_of_scope"


def test_partner_cannot_detokenize_403(client):
    tok = _tokenize(client)
    r = client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=PARTNER)
    assert r.status_code == 403


def test_support_can_tokenize_but_not_detokenize(client):
    r = client.post("/v1/tokens", headers=SUPPORT,
                    json={"subject_type": "phone", "value": "13800009999",
                          "city": "湛江"})
    assert r.status_code == 200
    tok = r.json()
    r2 = client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=SUPPORT)
    assert r2.status_code == 403


def test_tokenize_out_of_scope_rejected(client):
    r = client.post("/v1/tokens", headers=OPS_ZJ,
                    json={"subject_type": "phone", "value": "13800008888",
                          "city": "广州"})
    assert r.status_code == 403


def test_missing_subject_header_401(client):
    r = client.post("/v1/tokens", json={"subject_type": "phone",
                                        "value": "13800007777", "city": "湛江"})
    assert r.status_code == 401


def test_denied_attempt_is_audited(client, app):
    tok = _tokenize(client, city="湛江")
    client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=OPS_GZ)

    with app.state.SessionLocal() as db:
        from app.db import AuditEntry
        rows = db.query(AuditEntry).filter(AuditEntry.outcome == "deny").all()
        assert rows, "拒绝操作未写审计"
        detail = rows[-1].detail
        assert "out_of_scope" in detail


def test_grant_writes_audit(client, app):
    r = client.post("/v1/rbac/grant", headers=ADMIN,
                    json={"subject": "ops-new", "role": "ops", "city_scope": "深圳"})
    assert r.status_code == 200
    with app.state.SessionLocal() as db:
        from app.db import AuditEntry
        row = db.query(AuditEntry).filter(
            AuditEntry.action == "rbac_grant").one()
        assert "深圳" in row.detail


def test_grant_requires_permission(client):
    r = client.post("/v1/rbac/grant", headers=OPS_ZJ,
                    json={"subject": "x", "role": "admin"})
    assert r.status_code == 403


def test_auditor_can_verify_but_not_detokenize(client):
    tok = _tokenize(client)
    assert client.get("/v1/audit/verify", headers=AUDITOR).status_code == 200
    assert client.post(f"/v1/tokens/{tok['token_id']}/detokenize",
                       headers=AUDITOR).status_code == 403
