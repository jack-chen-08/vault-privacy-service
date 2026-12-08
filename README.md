# Vault Privacy Service — 数据安全与隐私保管库（可运行骨架）

面向 O2O 运营平台的 **PII 字段级加密保管 + 脱敏 SDK + RBAC + 哈希链审计 + 保留期删除** 的最小可运行实现。

> 本仓库是**可启动、可跑通、可测试**的工程骨架：`docker compose up` 一条命令起服务，
> `pytest` 45 项测试全绿，脱敏 SDK 在 240 条标注样本上 **召回 100% / 精确 99.4%**（报告见 `reports/masking-eval.md`）。
> 所有数字均可由仓库内脚本复现，不依赖外部服务。

---

## 1. 快速启动

### 方式 A：Docker（推荐，PostgreSQL 16）

```bash
# 1) 生成主密钥（仅首次）
export VAULT_MASTER_KEY=$(python3 -c 'import os,base64;print(base64.b64encode(os.urandom(32)).decode())')

# 2) 起服务（api + postgres）
docker compose up -d --build

# 3) 健康检查
curl -s localhost:1804/healthz
# {"status":"ok","time":"2026-12-08T..."}
```

### 方式 B：本地开发（SQLite）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export VAULT_MASTER_KEY=$(python3 -c 'import os,base64;print(base64.b64encode(os.urandom(32)).decode())')
export VAULT_DEMO_SEED=1
uvicorn app.main:app --port 1804
```

### 5 分钟功能验证（复制即可跑）

```bash
B=http://localhost:1804
H='-H Content-Type:application/json'

# 加密入库（admin 全域）
curl -s $H -H 'X-Subject: admin' -d '{"subject_type":"phone","value":"13812348000","city":"湛江"}' $B/v1/tokens
# {"token_id":1,"blind_index":"...","created":true}

# 解密回读
curl -s -X POST -H 'X-Subject: admin' $B/v1/tokens/1/detokenize

# 同城运营可解；跨城运营被拒（422 out_of_scope）
curl -s -X POST -H 'X-Subject: ops-zj' $B/v1/tokens/1/detokenize
curl -s -X POST -H 'X-Subject: ops-gz' $B/v1/tokens/1/detokenize

# 脱敏（任何角色）
curl -s $H -H 'X-Subject: partner-1' -d '{"text":"收件人：张三 电话13812348000"}' $B/v1/mask

# 审计链校验
curl -s -H 'X-Subject: auditor-1' $B/v1/audit/verify
# {"ok":true,"first_bad_seq":null,"checked":N}

# 保留期清理（可注入时钟，见测试）
curl -s -X POST -H 'X-Subject: admin' $B/v1/retention/cleanup
```

演示角色（`VAULT_DEMO_SEED=1` 时自动写入）：

| X-Subject | 角色 | 作用域 |
|---|---|---|
| `admin` | admin | 全域 |
| `ops-zj` | ops | 湛江 |
| `ops-gz` | ops | 广州 |
| `support-1` | support | 湛江（只能入库/脱敏，不能解盲）|
| `auditor-1` | auditor | 全域只读（审计校验）|
| `partner-1` | partner | 全域（仅脱敏）|

---

## 2. 架构

```
                 ┌──────────────────────────────────────────┐
  客户端 ──────▶ │ FastAPI (app/main.py)                    │
                 │  /v1/tokens           加密入库            │
                 │  /v1/tokens/{id}/detokenize  授权解盲      │
                 │  /v1/mask             脱敏 SDK           │
                 │  /v1/audit/verify     哈希链校验          │
                 │  /v1/retention/cleanup 保留期清理         │
                 └───────┬──────────────┬───────────────────┘
                         │              │
              ┌──────────▼─────┐  ┌─────▼──────────────────┐
              │ RBAC (rbac.py) │  │ Audit 哈希链 (audit.py) │
              │ 用户×角色×城市 │  │ 每次 allow/deny 都写链  │
              └────────┬───────┘  └────────────────────────┘
                       │
        ┌──────────────▼───────────────┐
        │ Vault (vault.py)             │
        │  AES-256-GCM + 盲索引 HMAC    │
        └──────────────┬───────────────┘
                       │
        ┌──────────────▼───────────────┐        ┌──────────────────┐
        │ PostgreSQL 16 / SQLite       │        │ KeyRing (kms.py) │
        │ vault_tokens（仅密文+盲索引）│◀───────│ 版本化数据密钥    │
        │ audit_log / retention_records│        │ 主密钥不入库      │
        └──────────────────────────────┘        └──────────────────┘
```

---

## 3. API

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/healthz` | — | 健康检查 |
| POST | `/v1/tokens` | `vault:tokenize` + 城市作用域 | 加密入库，返回 token_id 与盲索引 |
| POST | `/v1/tokens/{id}/detokenize` | `vault:detokenize` + 同城 | 解密；越权 403 / 跨城 422 |
| POST | `/v1/mask` | `vault:mask` | 文本脱敏，返回掩码文本与命中类型统计 |
| GET | `/v1/audit/verify` | `audit:verify` | 校验哈希链，返回首个坏行 seq |
| POST | `/v1/retention/cleanup` | `retention:run` | 清理到期数据 |
| POST | `/v1/keys/rotate` | `rbac:manage` | 轮换数据密钥（旧密文仍可解）|
| POST | `/v1/rbac/grant` | `rbac:manage` | 授予角色/作用域 |

完整 OpenAPI：`GET /openapi.json` 或 `GET /docs`。

---

## 4. 验收标准对照

| # | 验收要求 | 实现 | 证据（可复现） |
|---|---|---|---|
| 1 | 手机号/身份证/银行卡/邮箱/姓名/地址加密存储，库里无明文 | `vault.py` AES-256-GCM，AAD 绑定类型；`vault_tokens` 只存 `blind_index`+`ciphertext`+`key_version` | `tests/test_vault.py::test_no_plaintext_in_database`（ORM 与 sqlite 双路断言），`test_tokenize_detokenize_roundtrip` |
| 2 | 脱敏 SDK 覆盖 ≥8 类字段，240 条标注样本，召回率/误报率可复现 | `masking.py` 正则+校验位（Luhn、身份证加权）；`scripts/gen_samples.py` 生成 240 条（160 正/80 负） | `scripts/eval_masking.py` → `reports/masking-eval.md`：召回 **100%**、精确 **99.4%**、误报 **0.6%** |
| 3 | 越权/跨城解盲被拒，且允许与拒绝都写审计 | `rbac.py::authorize` + `main.py` deny 分支先 `commit` 审计再抛 403/422 | `tests/test_rbac.py`：同城 200、跨城 422 `out_of_scope`、partner 403、`test_denied_attempt_is_audited` |
| 4 | 哈希链审计，可定位被篡改的行 | `audit.py`：`sha256(prev_hash‖canonical(payload))`，verify 顺序重算 | `tests/test_audit.py::test_tamper_detail_detected_and_localized`（改 detail→定位 seq）、`test_deleting_a_row_breaks_chain` |
| 5 | 保留期按策略到期清除，删除有记录，时钟可注入 | `retention.py::run_cleanup(now=...)`；到期擦除密文+置 `deleted_at`+写审计 | `tests/test_retention.py`：179 天 0 删、181 天删 1、密文置空、删后 detokenize 404、幂等 |
| 6 | RBAC 覆盖角色×城市/站点，最小权限 | `rbac.py` 5 角色表 + `SCOPED_PERMISSIONS`；support 可入库不可解盲 | `tests/test_rbac.py` 全组 |
| 7 | 安全自检与依赖扫描报告 | `scripts/dep_scan.sh` + `reports/security-selfcheck.md` | 见报告；CI 中可接 `pip-audit` |
| 8 | 一条命令起服务，README 可照做 | `docker-compose.yml` + `Dockerfile` + 本文第 1 节 | `docker compose up -d --build` → `/healthz` 200 |
| 9 | 密钥轮换后历史密文仍可解 | `kms.py::rotate()` 版本化；`vault.py` 按 `key_version` 解密 | `tests/test_vault.py::test_key_rotation_keeps_old_ciphertext_readable` |

---

## 5. 测试

```bash
python3 -m pytest -q
# 45 passed
```

覆盖：加密往返、去重、密钥轮换、无明文落库、RBAC 五角色、跨城拒绝、拒绝审计、
哈希链篡改定位（改字段/删行/续写）、保留期删除与幂等、脱敏八类与误报控制、OpenAPI 契约。

## 6. 脱敏评测

```bash
python3 scripts/gen_samples.py     # 240 条标注样本（160 正例 / 80 负例）
python3 scripts/eval_masking.py    # → reports/masking-eval.md
```

## 7. 安全设计要点

- **主密钥不入库、不入仓**：仅经 `VAULT_MASTER_KEY` 环境变量注入；未配置时拒绝启动而非静默生成弱密钥。
- **AAD 绑定字段类型**：手机号密文无法冒充身份证密文使用。
- **盲索引独立密钥**：HMAC 索引密钥不随数据密钥轮换，历史去重与检索不会失效。
- **拒绝必留痕**：所有 deny 分支在抛异常前 `commit` 审计，避免被事务回滚吞掉（此 bug 在开发中被测试捕获）。
- **容器以非 root 运行**（uid 10001），带 healthcheck。

## 8. 已知边界

- 脱敏使用规则 + 校验位实现，**样本为本项目合成的模板语料**（非真实工单分布），
  真实环境需接入 NER 模型并重跑同一评测脚本；接口已按可替换设计。
- 保留期清理为「密文擦除 + 标记删除」，行保留用于审计对账；需要物理删除时可加 `VACUUM`/定期归档任务。
- 单机部署；多副本时需要把审计链写入串行化（当前依赖单写）；已在 README 标注为下一步。
- 共享基座表（`station_slots`）已建 schema 与唯一约束，预约接口不在本包范围（见并行交付的分包契约）。

## 9. 目录结构

```
app/
  main.py      FastAPI 路由与应用工厂
  vault.py     加解密与盲索引
  kms.py       版本化密钥环（KMS 适配层）
  rbac.py      角色权限与作用域判定
  audit.py     哈希链审计
  retention.py 保留期清理
  masking.py   脱敏 SDK
  db.py        数据模型
tests/         45 项 pytest
scripts/       样本生成、评测、依赖扫描
samples/       240 条标注样本
reports/       评测与安全自检报告
```
