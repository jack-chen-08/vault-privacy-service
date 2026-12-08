#!/usr/bin/env bash
# 依赖漏洞扫描：优先 pip-audit，退化为 pip list 快照 + 手工核对清单
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p reports
OUT=reports/dependency-scan.txt
{
  echo "# 依赖扫描 $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "## pip list"
  python3 -m pip list 2>/dev/null | sed -n '1,200p' || true
  echo
  if python3 -m pip show pip-audit >/dev/null 2>&1; then
    echo "## pip-audit"
    python3 -m pip_audit -r requirements.txt || true
  else
    echo "## pip-audit 未安装"
    echo "安装后重跑： python3 -m pip install pip-audit && bash scripts/dep_scan.sh"
  fi
} > "$OUT"
echo "written $OUT"
