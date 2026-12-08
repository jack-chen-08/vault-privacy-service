"""PII 脱敏 SDK（规则层）。

骨架阶段以正则 + 校验位实现确定性脱敏，接口与线上一致：
  mask_text(text) -> MaskResult(masked_text, matches[])
后续可替换为 NER 模型，调用方无需改动。

覆盖类型：phone / id_card / bank_card / email / name / address / plate / passport
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------- 校验工具 ----------
def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def id_card_ok(s: str) -> bool:
    if len(s) == 18:
        body, check = s[:17], s[17].upper()
        if not body.isdigit():
            return False
        weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
        codes = "10X98765432"
        total = sum(int(body[i]) * weights[i] for i in range(17))
        return codes[total % 11] == check
    return len(s) == 15 and s.isdigit()


# ---------- 匹配器 ----------
@dataclass
class Match:
    type: str
    start: int
    end: int
    value: str
    masked: str


@dataclass
class MaskResult:
    masked_text: str
    matches: list[Match] = field(default_factory=list)


RE_PHONE = re.compile(r"(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d(?:[-\s]?\d{4}){2}(?!\d)")
RE_ID18 = re.compile(r"(?<![0-9A-Za-z])[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])"
                     r"(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])")
RE_ID15 = re.compile(r"(?<![0-9A-Za-z])[1-9]\d{5}\d{2}(?:0[1-9]|1[0-2])"
                     r"(?:0[1-9]|[12]\d|3[01])\d{3}(?![0-9A-Za-z])")
RE_BANK = re.compile(r"(?<!\d)(?:\d[ -]?){15,18}\d(?!\d)")
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
RE_NAME = re.compile(r"(?:姓名|收件人|联系人|客户|骑手|司机|寄件人|签收人|收货人)"
                     r"[:：\s]{0,3}([\u4e00-\u9fa5]{2,4})")
RE_PLATE = re.compile(r"(?<![A-Za-z0-9])[\u4e00-\u9fa5][A-Z][A-Z0-9]{5,6}(?![A-Za-z0-9])")
RE_PASSPORT = re.compile(r"(?<![A-Za-z0-9])[EGDSP]\d{8}(?![A-Za-z0-9])")
# 常见姓氏（用于姓名候选校验，显著降低「客户电话」被误判为姓名）
SURNAMES = set("赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨朱秦尤许何吕施张孔曹严华金魏陶姜"
               "戚谢邹喻柏水窦章云苏潘葛奚范彭郎鲁韦昌马苗凤花方俞任袁柳鲍史唐费"
               "廉岑薛雷霍倪汤滕殷罗毕郝邬安常乐于时傅皮卞齐康伍余元卜顾孟平黄和"
               "穆萧尹姚邵湛汪祁毛禹狄米贝明臧计伏成戴谈宋茅庞熊纪舒屈项祝董梁杜"
               "阮蓝闵席季麻强贾路娄危江童颜郭梅盛林刁钟徐邱骆高夏蔡田樊胡凌霍万")
NAME_STOPWORDS = {"电话", "手机", "手机号", "号码", "信息", "地址", "工号", "名下"}

RE_ADDR = re.compile(
    r"(?:[\u4e00-\u9fa5]{2,8}(?:省|自治区))?"
    r"(?:[\u4e00-\u9fa5]{2,8}市)"
    r"(?:[\u4e00-\u9fa5]{2,8}(?:区|县))?"
    r"[\u4e00-\u9fa50-9]{2,20}?"
    r"(?:路|街|道|巷|大道)[0-9]{0,4}号?"
    r"(?:[\u4e00-\u9fa50-9]{0,10}(?:栋|号楼|单元|室|层))?"
)


def _mask_phone(v: str) -> str:
    digits = re.sub(r"\D", "", v)
    if digits.startswith("86"):
        digits = digits[2:]
    return digits[:3] + "****" + digits[-4:]


def _mask_id(v: str) -> str:
    v = v.upper()
    if len(v) == 18:
        return v[:6] + "*" * 8 + v[-4:]
    return v[:6] + "*" * 6 + v[-3:]


def _mask_bank(v: str) -> str:
    digits = re.sub(r"\D", "", v)
    return digits[:4] + " **** **** " + digits[-4:]


def _mask_email(v: str) -> str:
    local, _, domain = v.partition("@")
    head = local[0] if local else "*"
    return f"{head}***@{domain}"


def _mask_name(v: str) -> str:
    return v[0] + "*" * (len(v) - 1)


def _mask_plate(v: str) -> str:
    return v[:2] + "***" + v[-2:]


def _mask_passport(v: str) -> str:
    return v[:2] + "****" + v[-2:]


def _mask_addr(v: str) -> str:
    m = re.search(r"(路|街|道|巷|大道)", v)
    if not m:
        return v[:2] + "****"
    idx = m.start() + 1
    return v[:idx] + "****"


MASKS = {
    "phone": _mask_phone,
    "id_card": _mask_id,
    "bank_card": _mask_bank,
    "email": _mask_email,
    "name": _mask_name,
    "plate": _mask_plate,
    "passport": _mask_passport,
    "address": _mask_addr,
}

# 优先级：数字类长串优先（避免银行卡被当手机号/身份证截断）
PRIORITY = ["bank_card", "id_card", "phone", "passport", "email", "plate", "address", "name"]


def _collect(text: str) -> list[Match]:
    found: list[Match] = []

    for m in RE_ID18.finditer(text):
        if id_card_ok(m.group()):
            found.append(Match("id_card", m.start(), m.end(), m.group(),
                               _mask_id(m.group())))
    for m in RE_ID15.finditer(text):
        # 18 位样本的 15 位前缀也要排除
        if any(abs(m.start() - f.start()) < 3 for f in found if f.type == "id_card"):
            continue
        found.append(Match("id_card", m.start(), m.end(), m.group(), _mask_id(m.group())))

    for m in RE_BANK.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        # 已落在身份证/手机号区间内的跳过
        if any(not (m.end() <= f.start or m.start() >= f.end)
               for f in found if f.type in {"id_card", "phone"}):
            continue
        if luhn_ok(digits):
            found.append(Match("bank_card", m.start(), m.end(), m.group(),
                               _mask_bank(m.group())))

    for m in RE_PHONE.finditer(text):
        if any(not (m.end() <= f.start or m.start() >= f.end) for f in found):
            continue
        found.append(Match("phone", m.start(), m.end(), m.group(), _mask_phone(m.group())))

    for m in RE_PASSPORT.finditer(text):
        if any(not (m.end() <= f.start or m.start() >= f.end) for f in found):
            continue
        found.append(Match("passport", m.start(), m.end(), m.group(),
                           _mask_passport(m.group())))

    for m in RE_EMAIL.finditer(text):
        if any(not (m.end() <= f.start or m.start() >= f.end) for f in found):
            continue
        found.append(Match("email", m.start(), m.end(), m.group(), _mask_email(m.group())))

    for m in RE_PLATE.finditer(text):
        if any(not (m.end() <= f.start or m.start() >= f.end) for f in found):
            continue
        found.append(Match("plate", m.start(), m.end(), m.group(), _mask_plate(m.group())))

    for m in RE_ADDR.finditer(text):
        if any(not (m.end() <= f.start or m.start() >= f.end) for f in found):
            continue
        found.append(Match("address", m.start(), m.end(), m.group(),
                           _mask_addr(m.group())))

    for m in RE_NAME.finditer(text):
        g = m.group(1)
        s, e = m.start(1), m.end(1)
        if g in NAME_STOPWORDS or g[0] not in SURNAMES:
            continue
        if any(not (e <= f.start or s >= f.end) for f in found):
            continue
        found.append(Match("name", s, e, g, _mask_name(g)))

    found.sort(key=lambda x: (x.start, -x.end))
    return found


def mask_text(text: str) -> MaskResult:
    matches = _collect(text)
    if not matches:
        return MaskResult(masked_text=text, matches=[])
    out, cursor = [], 0
    for m in matches:
        if m.start < cursor:
            continue
        out.append(text[cursor:m.start])
        out.append(m.masked)
        cursor = m.end
    out.append(text[cursor:])
    return MaskResult(masked_text="".join(out), matches=matches)
