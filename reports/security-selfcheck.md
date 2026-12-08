# 安全自检报告（骨架版）

- 范围：Vault Privacy Service 骨架仓库（app/ + 容器配置）
- 日期：2026-12-08
- 方法：OWASP ASVS 4.0 关键项人工核对 + 依赖扫描脚本 + 威胁建模（STRIDE 简版）
- 复现：`bash scripts/dep_scan.sh`、`python3 -m pytest -q`

## 1. 已实施控制

| 类别 | 控制项 | 实现位置 | 状态 |
|---|---|---|---|
| 密码学 | 字段级加密使用 AES-256-GCM（AEAD，含完整性校验） | `app/vault.py` | 已实施 |
| 密码学 | 随机 96-bit nonce，逐条生成，不复用 | `app/vault.py::_encrypt` | 已实施 |
| 密码学 | AAD 绑定字段类型，防止跨类型密文复用 | `app/vault.py`（AAD=subject_type） | 已实施 |
| 密码学 | 密钥版本化，支持轮换且历史数据可解 | `app/kms.py::rotate` | 已实施 |
| 密码学 | 主密钥不入库、不入仓、不落日志；缺失时拒绝启动 | `app/kms.py::load_master_key` | 已实施 |
| 访问控制 | 5 角色最小权限，按城市/站点作用域收窄 | `app/rbac.py` | 已实施 |
| 访问控制 | 默认拒绝：无绑定即无权限 | `app/rbac.py::authorize` | 已实施 |
| 访问控制 | 敏感操作（解盲/清理/轮换/授权）逐次鉴权 | `app/main.py` | 已实施 |
| 日志与监控 | 允许与拒绝均写审计，拒绝先提交后抛错 | `app/main.py`、`app/audit.py` | 已实施 |
| 日志与监控 | 审计链哈希防篡改，可定位首个坏行 | `app/audit.py::verify` | 已实施 |
| 日志与监控 | 审计不含明文（resource 用 token_id，detail 不带值） | `app/main.py` | 已实施 |
| 数据保护 | 库里无明文：仅 HMAC 盲索引 + 密文 | `tests/test_vault.py` | 已验证 |
| 数据保护 | 保留期到期擦除密文 + 删除记录 | `app/retention.py` | 已实施 |
| 输入校验 | Pydantic 模型限长、枚举类型、长度上限 | `app/main.py` | 已实施 |
| 容器 | 非 root 运行（uid 10001）、只读应用层、healthcheck | `Dockerfile` | 已实施 |
| 配置 | 无硬编码密钥；`.env` 已在 `.gitignore` | `.gitignore` / `docker-compose.yml` | 已实施 |

## 2. OWASP Top 10 (2021) 对照

| 项 | 结论 | 说明 |
|---|---|---|
| A01 访问控制失效 | 已缓解 | 服务端集中鉴权，不依赖前端；跨城/跨角色用例已测（403/422） |
| A02 加密机制失效 | 已缓解 | AES-GCM + 版本化密钥；无弱哈希用于机密性 |
| A03 注入 | 已缓解 | 全链路 SQLAlchemy 参数化，无字符串拼 SQL；测试中篡改用例同样使用绑定参数 |
| A04 不安全设计 | 部分 | 已做威胁建模（见第 4 节），但缺少限流与账户锁定 |
| A05 安全配置错误 | 部分 | 主密钥强制注入、非 root 容器；**HTTPS/TLS 终止与 CORS 白名单未在骨架内实现**（部署层负责）|
| A06 易受攻击组件 | 待执行 | `scripts/dep_scan.sh` 已就绪，需在 CI 安装 `pip-audit` 后出正式结果 |
| A07 认证失效 | 待实施 | 骨架以 `X-Subject` 头模拟已认证主体，**生产必须接统一身份（OIDC/JWT）** |
| A08 数据完整性失效 | 已缓解 | 审计哈希链 + 密文 AEAD 完整性 |
| A09 日志监控不足 | 已缓解 | 允许/拒绝双写、链校验接口；未接 SIEM |
| A10 SSRF | 不适用 | 服务不发起出站请求 |

## 3. 依赖扫描

- 脚本：`scripts/dep_scan.sh`（输出 `reports/dependency-scan.txt`）
- 当前状态：脚本已就绪；正式漏洞库比对需安装 `pip-audit`：
  ```bash
  python3 -m pip install pip-audit
  bash scripts/dep_scan.sh
  ```
- 版本锁定：`requirements.txt` 全部 == 固定版本，避免漂移。

## 4. 威胁建模（STRIDE 简版）

| 威胁 | 场景 | 现有控制 | 残余风险 |
|---|---|---|---|
| 信息泄露 | 拖库 | 仅密文+盲索引；主密钥不在库 | 主密钥管理依赖部署环境 KMS |
| 信息泄露 | 越权查询 | RBAC + 城市作用域 | 需配合统一身份 |
| 篡改 | 改审计日志掩盖痕迹 | 哈希链 + 定位坏行 | 攻击者可删整条链尾（需外部锚定，如每日根哈希上链/异地） |
| 抵赖 | 否认执行解盲 | 每次解盲写审计含 actor | 需时间源可信（NTP 加固） |
| 提权 | 自授 admin | `rbac:manage` 仅 admin；grant 动作已写审计（`rbac_grant`） | revoke 接口待补 |
| 拒绝服务 | 大文本打脱敏接口 | `max_length=20000` | 需网关限流 |

## 5. 待办（按优先级）

1. **P0**：接入统一身份（OIDC/JWT），替换 `X-Subject` 演示头。
2. **P1**：CI 中运行 `pip-audit`，失败即阻断合并。
3. **P1**：审计链每日根哈希外锚（对象存储 WORM / 上级系统）。
4. **P2**：网关限流与异常登录告警；接入 SIEM。
5. **P2**：`/v1/rbac/revoke` 接口与审计。
