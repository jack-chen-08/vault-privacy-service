#!/usr/bin/env bash
# 端到端冒烟：对已启动的服务跑完整主流程并断言结果
set -uo pipefail
B=${BASE_URL:-http://localhost:1804}
PY=python3
fail=0

chk() { # chk <名称> <期望子串> <实际>
  if [[ "$3" == *"$2"* ]]; then echo "  PASS  $1"; else echo "  FAIL  $1"; echo "        期望含: $2"; echo "        实际: $3"; fail=1; fi
}

echo "== 0) healthz =="
chk healthz '"status":"ok"' "$(curl -s $B/healthz)"

echo "== 1) 加密入库 =="
R=$(curl -s -H 'Content-Type: application/json' -H 'X-Subject: admin' \
  -d '{"subject_type":"phone","value":"13812348000","city":"湛江"}' $B/v1/tokens)
chk tokenize '"created":true' "$R"
TID=$(echo "$R" | $PY -c 'import sys,json;print(json.load(sys.stdin)["token_id"])')
echo "  token_id=$TID"

echo "== 2) 库中无明文（直查 PostgreSQL） =="
RAW=$(docker compose -f "$(dirname "$0")/../docker-compose.yml" exec -T db \
  psql -U vault -d vault -tAc "select coalesce(string_agg(ciphertext::text,''),'') from vault_tokens" 2>/dev/null)
if [[ "$RAW" == *"13812348000"* ]]; then echo "  FAIL  库中出现明文"; fail=1; else echo "  PASS  vault_tokens.ciphertext 无明文"; fi
if [[ -n "$RAW" ]]; then echo "  PASS  密文非空（$(echo -n "$RAW" | wc -c) 字符）"; else echo "  FAIL  密文为空"; fail=1; fi

echo "== 3) 同城可解 / 跨城被拒 / 无权限被拒 =="
chk "ops-zj 解密" '13812348000' "$(curl -s -X POST -H 'X-Subject: ops-zj' $B/v1/tokens/$TID/detokenize)"
chk "ops-gz 跨城 422" 'out_of_scope' "$(curl -s -X POST -H 'X-Subject: ops-gz' $B/v1/tokens/$TID/detokenize)"
chk "partner 403" 'permission_denied' "$(curl -s -X POST -H 'X-Subject: partner-1' $B/v1/tokens/$TID/detokenize)"

echo "== 4) 脱敏 =="
M=$(curl -s -H 'Content-Type: application/json' -H 'X-Subject: partner-1' \
  -d '{"text":"收件人：张三 电话13812348000 身份证110101199003074514"}' $B/v1/mask)
chk "手机掩码" '138****8000' "$M"
chk "姓名掩码" '张*' "$M"
chk "身份证掩码" '110101********4514' "$M"

echo "== 5) 审计链校验 =="
chk "链完整" '"ok":true' "$(curl -s -H 'X-Subject: auditor-1' $B/v1/audit/verify)"

echo "== 6) 密钥轮换后旧密文仍可解 =="
chk "轮换到 v2" '"active_version":2' "$(curl -s -X POST -H 'X-Subject: admin' $B/v1/keys/rotate)"
chk "v1 密文仍可解" '13812348000' "$(curl -s -X POST -H 'X-Subject: admin' $B/v1/tokens/$TID/detokenize)"

echo "== 7) 保留期清理（未到期不动） =="
chk "清理 0 条" '"deleted":0' "$(curl -s -X POST -H 'X-Subject: admin' $B/v1/retention/cleanup)"

echo
if [[ $fail -eq 0 ]]; then echo "ALL SMOKE CHECKS PASSED"; else echo "SMOKE FAILED"; fi
exit $fail
