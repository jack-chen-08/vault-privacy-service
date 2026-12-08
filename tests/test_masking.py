"""AC-2：脱敏 SDK 各类掩码与误报控制。"""
from __future__ import annotations

from app.masking import luhn_ok, mask_text
from tests.conftest import PARTNER, ADMIN


def test_phone_masked():
    r = mask_text("客户电话 13812348000，请回电")
    assert "13812348000" not in r.masked_text
    assert "138****8000" in r.masked_text


def test_id_card_masked():
    r = mask_text("身份证 110101199003074514")
    assert "110101199003074514" not in r.masked_text
    assert "110101********4514" in r.masked_text


def test_bank_card_masked():
    r = mask_text("卡号 6222020200112233446")
    assert "6222020200112233446" not in r.masked_text
    assert "6222 **** **** 3446" in r.masked_text


def test_email_masked():
    r = mask_text("邮箱 Zhang.San@Example.com")
    assert "Zhang.San@Example.com" not in r.masked_text
    assert "Z***@Example.com" in r.masked_text


def test_name_masked():
    r = mask_text("收件人：张三")
    assert "张三" not in r.masked_text
    assert "张*" in r.masked_text


def test_address_masked():
    r = mask_text("地址 湛江市赤坎区人民大道北12号3栋502室")
    assert "12号3栋502室" not in r.masked_text
    assert "****" in r.masked_text


def test_plate_masked():
    r = mask_text("车牌 粤G12345")
    assert "粤G12345" not in r.masked_text


def test_multiple_entities_single_pass():
    r = mask_text("联系人：张三 13812348000 110101199003074514")
    assert "13812348000" not in r.masked_text
    assert "110101199003074514" not in r.masked_text
    assert len(r.matches) >= 3


def test_false_positive_controls():
    # 订单号（非 Luhn）、金额、日期、邮编、时间戳都不应被当成卡号
    cases = [
        "订单号 202612081234567 已发货",
        "金额 1234.56 元",
        "日期 2026-12-08 09:30",
        "邮编 524000",
        "流水 0000000000000000001",
    ]
    for c in cases:
        r = mask_text(c)
        assert not [m for m in r.matches if m.type == "bank_card"], c


def test_luhn_validation():
    assert luhn_ok("6222020200112233446") is True
    assert luhn_ok("6222020200112233447") is False


def test_mask_endpoint_partner_allowed(client):
    r = client.post("/v1/mask", headers=PARTNER,
                    json={"text": "电话13812348000"})
    assert r.status_code == 200
    assert r.json()["match_count"] == 1
    assert r.json()["types"] == {"phone": 1}


def test_mask_endpoint_reports_types(client):
    r = client.post("/v1/mask", headers=ADMIN,
                    json={"text": "张三 13812348000 110101199003074514"})
    types = r.json()["types"]
    assert types.get("phone") == 1
    assert types.get("id_card") == 1
