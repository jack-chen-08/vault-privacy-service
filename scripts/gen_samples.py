"""生成 240 条标注样本（8 类 PII 正例各 20 条 + 80 条负例）。

标注在生成时确定（start/end 由构造字符串直接定位），不反向依赖脱敏正则，
避免「用被测实现生成答案」的循环论证。
"""
from __future__ import annotations

import json
import random
from pathlib import Path

random.seed(20261208)

SURNAMES = "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗"
GIVEN = ["伟", "芳", "娜", "敏", "静", "磊", "洋", "勇", "艳", "杰",
         "涛", "明", "超", "秀英", "桂英", "建华", "文博", "雨欣"]
CITIES = ["湛江市", "广州市", "深圳市", "佛山市", "珠海市"]
DISTRICTS = ["赤坎区", "霞山区", "麻章区", "天河区", "南山区"]
ROADS = ["人民大道北", "解放路", "海滨大道", "中山路", "建设街"]
PLATE_PREFIX = ["粤G", "粤A", "粤B", "粤S", "粤C"]
DOMAINS = ["example.com", "test.cn", "mail.com", "corp.cn", "163.com"]


def luhn_complete(body18: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(body18)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return body18 + str((10 - total % 10) % 10)


def id_complete(body17: str) -> str:
    w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    c = "10X98765432"
    t = sum(int(body17[i]) * w[i] for i in range(17))
    return body17 + c[t % 11]


def phone() -> str:
    return random.choice(["13", "15", "18", "17", "19"]) + "".join(
        str(random.randint(0, 9)) for _ in range(9))


def id_card() -> str:
    body = random.choice(["110101", "440801", "440301", "440601", "440401"])
    body += f"{random.randint(1950, 2005):04d}"
    body += f"{random.randint(1, 12):02d}{random.randint(1, 28):02d}"
    body += f"{random.randint(100, 999):03d}"
    return id_complete(body)


def bank_card() -> str:
    body = "6222" + "".join(str(random.randint(0, 9)) for _ in range(14))
    return luhn_complete(body)


def email() -> str:
    local = random.choice(["zhang.san", "lisi", "wang_wu", "zhaoliu", "chenqi"])
    return f"{local}@{random.choice(DOMAINS)}"


def name() -> str:
    return random.choice(SURNAMES) + random.choice(GIVEN)


def address() -> str:
    return (f"{random.choice(CITIES)}{random.choice(DISTRICTS)}"
            f"{random.choice(ROADS)}{random.randint(1, 200)}号"
            f"{random.randint(1, 20)}栋{random.randint(101, 2500)}室")


def plate() -> str:
    return f"{random.choice(PLATE_PREFIX)}{random.choice('ABCDEFG')}" + \
           "".join(random.choice("0123456789") for _ in range(5))


def passport() -> str:
    return random.choice("EGDSP") + "".join(str(random.randint(0, 9)) for _ in range(8))


TEMPLATES = {
    "phone": ["联系电话 {v}", "手机 {v}，请尽快回电", "客户电话：{v}", "骑手 {v} 已接单",
              "收货人手机号 {v}"],
    "id_card": ["身份证号 {v}", "证件号码：{v}", "实名信息 {v}", "注册证件 {v}"],
    "bank_card": ["银行卡 {v}", "卡号：{v}", "结算账户 {v}", "退款至 {v}"],
    "email": ["邮箱 {v}", "联系邮箱：{v}", "发票发送至 {v}", "账号 {v}"],
    "name": ["姓名：{v}", "收件人 {v}", "联系人：{v}", "骑手 {v} 已到店", "客户 {v} 投诉"],
    "address": ["地址 {v}", "收货地址：{v}", "寄送至 {v}"],
    "plate": ["车牌 {v}", "车辆 {v} 已入库", "配送车辆：{v}"],
    "passport": ["护照号 {v}", "证件 {v}", "出境人员护照 {v}"],
}

GENS = {
    "phone": phone, "id_card": id_card, "bank_card": bank_card, "email": email,
    "name": name, "address": address, "plate": plate, "passport": passport,
}

NEGATIVES = [
    "订单号 {n} 已发货", "运单 {n} 预计明日送达", "金额 {m} 元已结算",
    "日期 2026-12-{d:02d} 09:{m2:02d} 完成签收", "邮编 524000",
    "流水号 {n}", "批次 BATCH-{n} 质检通过", "优惠券满{m}减{off}",
    "服务时长 {m2} 分钟", "评分 {r}.{r2} 分", "库存 {m} 件",
    "SKU {n} 缺货", "会话ID sess_{n}", "任务编号 T{n} 已关闭",
    "退款比例 {r}%", "折扣 {r}.{r2} 折", "温度 {t}℃ 正常", "距离 {km} 公里",
]


def main() -> None:
    out = Path(__file__).resolve().parents[1] / "samples" / "masking_samples.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    idx = 0

    # 正例：8 类 × 20 = 160
    for stype, gen in GENS.items():
        for i in range(20):
            value = gen()
            tpl = TEMPLATES[stype][i % len(TEMPLATES[stype])]
            text = "【" + str(1000 + idx) + "】" + tpl.format(v=value)
            start = text.find(value)
            assert start >= 0, (stype, value, text)
            idx += 1
            rows.append({
                "id": f"pos-{stype}-{i:02d}",
                "text": text,
                "entities": [{"type": stype, "start": start,
                              "end": start + len(value), "value": value}],
            })

    # 负例：80 条，无标注实体
    for i in range(80):
        tpl = NEGATIVES[i % len(NEGATIVES)]
        m_val = random.randint(10, 9999)
        text = "【" + str(3000 + i) + "】" + tpl.format(
            n=random.randint(10**8, 10**11),
            m=m_val,
            off=m_val // 10,
            km=max(1, m_val // 100),
            d=random.randint(1, 28),
            m2=random.randint(1, 59),
            r=random.randint(1, 9),
            r2=random.randint(0, 9),
            t=random.randint(-5, 40),
        )
        rows.append({"id": f"neg-{i:03d}", "text": text, "entities": []})

    with out.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"wrote {len(rows)} samples -> {out}")


if __name__ == "__main__":
    main()
