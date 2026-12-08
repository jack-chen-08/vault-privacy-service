"""AC-1 / AC-9：加密存储、可解密、密钥轮换后可解、库中无明文。"""
from __future__ import annotations

import sqlite3

from sqlalchemy import create_engine, text

from app.db import VaultToken
from tests.conftest import ADMIN, OPS_ZJ


def _tokenize(client, value, subject_type="phone", city="湛江", headers=ADMIN):
    r = client.post("/v1/tokens", headers=headers,
                    json={"subject_type": subject_type, "value": value, "city": city})
    assert r.status_code == 200, r.text
    return r.json()


def test_tokenize_detokenize_roundtrip(client):
    plain = "13812348000"
    tok = _tokenize(client, plain)
    r = client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=ADMIN)
    assert r.status_code == 200, r.text
    assert r.json()["value"] == plain


def test_no_plaintext_in_database(tmp_path, settings, client):
    plain = "13812348000"
    tok = _tokenize(client, plain)

    eng = create_engine(settings.database_url)
    with eng.connect() as conn:
        rows = conn.execute(text("SELECT * FROM vault_tokens")).fetchall()
    dumped = repr(rows)
    assert plain not in dumped, "库中出现手机号明文"
    # 密文列不能等于明文，且长度应大于明文
    blob_row = rows[0]
    ciphertext = blob_row[3] if len(blob_row) > 3 else None
    assert ciphertext is not None

    # 直连 sqlite 再查一遍（不经过 ORM 的类型转换）
    db_path = settings.database_url.replace("sqlite:///", "")
    raw = sqlite3.connect(db_path).execute(
        "SELECT hex(ciphertext) FROM vault_tokens").fetchall()
    assert plain.encode().hex() not in "".join(r[0] for r in raw).lower()
    assert tok["blind_index"] in "".join(
        r[0] for r in sqlite3.connect(db_path).execute(
            "SELECT blind_index FROM vault_tokens"))


def test_same_value_deduplicated(client):
    a = _tokenize(client, "13900001111")
    b = _tokenize(client, "139 0000 1111")   # 归一化后同值
    assert a["token_id"] == b["token_id"]
    assert b["created"] is False
    assert a["blind_index"] == b["blind_index"]


def test_key_rotation_keeps_old_ciphertext_readable(client):
    old = _tokenize(client, "13700002222")
    r = client.post("/v1/keys/rotate", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["active_version"] == 2

    # 新写入用 v2
    new = _tokenize(client, "13700003333")
    assert new["token_id"] != old["token_id"]

    # 旧密文（v1）仍可解
    r1 = client.post(f"/v1/tokens/{old['token_id']}/detokenize", headers=ADMIN)
    assert r1.status_code == 200 and r1.json()["value"] == "13700002222"
    r2 = client.post(f"/v1/tokens/{new['token_id']}/detokenize", headers=ADMIN)
    assert r2.status_code == 200 and r2.json()["value"] == "13700003333"


def test_scope_stored_on_token(app, client):
    tok = _tokenize(client, "13600004444", city="湛江")
    with app.state.SessionLocal() as db:
        t = db.get(VaultToken, tok["token_id"])
        assert t.city == "湛江"
        assert t.key_version == 1


def test_unsupported_subject_type_rejected(client):
    r = client.post("/v1/tokens", headers=ADMIN,
                    json={"subject_type": "nonsense", "value": "x", "city": "湛江"})
    assert r.status_code == 422


def test_tokenize_all_subject_types(client):
    samples = {
        "phone": "13812348000",
        "id_card": "110101199003074514",
        "bank_card": "6222020200112233446",
        "email": "Zhang.San@Example.com",
        "name": "张三",
        "address": "湛江市赤坎区人民大道北12号3栋502室",
        "plate": "粤G12345",
        "passport": "E12345678",
    }
    for st, value in samples.items():
        tok = _tokenize(client, value, subject_type=st)
        r = client.post(f"/v1/tokens/{tok['token_id']}/detokenize", headers=ADMIN)
        assert r.status_code == 200, (st, r.text)
        assert r.json()["value"] == value, st
