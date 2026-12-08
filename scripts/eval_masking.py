"""在 240 条标注样本上评测脱敏 SDK，输出 reports/masking-eval.md。

指标定义（实体级，span 重叠 ≥ 60% 且类型一致记为命中）：
  recall    = 命中实体 / 应有实体
  precision = 命中实体 / 预测实体
  FP rate   = 预测中未标注的比例（含类型错判与位置错判）
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.masking import mask_text  # noqa: E402

THRESH = 0.6


def overlap(a0: int, a1: int, b0: int, b1: int) -> float:
    inter = max(0, min(a1, b1) - max(a0, b0))
    union = max(a1 - b0, b1 - a0) if (a1 > b0 and b1 > a0) else 1
    span = max(1, min(a1 - a0, b1 - b0))
    return inter / span


def main() -> None:
    src = ROOT / "samples" / "masking_samples.jsonl"
    samples = [json.loads(line) for line in src.read_text(encoding="utf-8").splitlines() if line.strip()]

    per_type = defaultdict(lambda: {"tp": 0, "fn": 0, "pred": 0, "fp": 0})
    total_pred = 0
    total_hit = 0
    total_gold = 0
    fp_examples: list[str] = []

    for s in samples:
        gold = s["entities"]
        preds = mask_text(s["text"]).matches
        total_gold += len(gold)
        total_pred += len(preds)

        matched_gold = set()
        for p in preds:
            hit = False
            for gi, g in enumerate(gold):
                if g["type"] == p.type and overlap(p.start, p.end, g["start"], g["end"]) >= THRESH:
                    matched_gold.add(gi)
                    hit = True
                    break
            if hit:
                total_hit += 1
                per_type[p.type]["tp"] += 1
            else:
                per_type[p.type]["fp"] += 1
                if len(fp_examples) < 8:
                    fp_examples.append(f"{s['id']} | {p.type} | {p.value!r}")
            per_type[p.type]["pred"] += 1
        for gi, g in enumerate(gold):
            if gi not in matched_gold:
                per_type[g["type"]]["fn"] += 1

    def ratio(a, b):
        return (a / b) if b else 0.0

    ref_all = ratio(total_hit, total_gold)
    prec_all = ratio(total_hit, total_pred)
    fp_rate = ratio(total_pred - total_hit, total_pred)

    lines = [
        "# 脱敏 SDK 评测报告",
        "",
        f"- 样本数：**{len(samples)}**（正例 {sum(1 for s in samples if s['entities'])} / 负例 {sum(1 for s in samples if not s['entities'])}）",
        f"- 应有实体：{total_gold}；预测实体：{total_pred}；命中：{total_hit}",
        f"- **实体级召回率：{ref_all:.1%}**",
        f"- **实体级精确率：{prec_all:.1%}**",
        f"- **误报率（预测中未标注占比）：{fp_rate:.1%}**",
        "",
        "## 分类型明细",
        "",
        "| 类型 | 应有 | 命中(TP) | 漏报(FN) | 预测 | 误报(FP) | 召回 | 精确 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for t in sorted(per_type):
        d = per_type[t]
        expected = d["tp"] + d["fn"]
        lines.append(
            f"| {t} | {expected} | {d['tp']} | {d['fn']} | {d['pred']} | {d['fp']} | "
            f"{ratio(d['tp'], expected):.1%} | {ratio(d['tp'], d['pred']):.1%} |")

    lines += ["", "## 误报样本（最多 8 条）", ""]
    if fp_examples:
        for e in fp_examples:
            lines.append(f"- `{e}`")
    else:
        lines.append("- 无")

    lines += [
        "",
        "## 复现",
        "",
        "```bash",
        "python3 scripts/gen_samples.py      # 生成 240 条样本",
        "python3 scripts/eval_masking.py     # 生成本报告",
        "```",
        "",
        "> 说明：骨架阶段使用规则 + 校验位（Luhn / 身份证加权）实现，",
        "> 生产环境将替换为 NER 模型 + 规则兜底，接口不变。",
    ]

    out = ROOT / "reports" / "masking-eval.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:12]))
    print(f"\n-> {out}")


if __name__ == "__main__":
    main()
