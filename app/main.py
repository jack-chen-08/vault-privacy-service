"""FastAPI 应用：数据安全与隐私保管库（骨架版）。

启动即用：
    docker compose up -d
    curl localhost:1804/healthz

本地开发：
    export VAULT_MASTER_KEY=$(python3 -c 'import os,base64;print(base64.b64encode(os.urandom(32)).decode())')
    uvicorn app.main:app --port 1804
"""
from __future__ import annotations

import datetime as dt
import os
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from .audit import AuditLog
from .config import Settings, get_settings
from .db import Base, VaultToken
from .kms import KeyRing, load_master_key
from .masking import mask_text
from .rbac import authorize, grant, load_principal
from .retention import register as register_retention
from .retention import run_cleanup
from .vault import SUBJECT_TYPES, VaultService


# ---------------- 请求/响应模型 ----------------
class TokenizeIn(BaseModel):
    subject_type: str = Field(..., description="、".join(sorted(SUBJECT_TYPES)))
    value: str = Field(..., min_length=1, max_length=512)
    city: str = Field(..., min_length=1, max_length=32)
    station: Optional[str] = Field(None, max_length=64)


class TokenizeOut(BaseModel):
    token_id: int
    blind_index: str
    created: bool


class DetokenizeOut(BaseModel):
    token_id: int
    subject_type: str
    value: str


class MaskIn(BaseModel):
    text: str = Field(..., max_length=20000)


class MaskOut(BaseModel):
    masked_text: str
    match_count: int
    types: dict[str, int]


class CleanupOut(BaseModel):
    run_id: str
    scanned: int
    deleted: int
    now: str


class VerifyOut(BaseModel):
    ok: bool
    first_bad_seq: Optional[int]
    checked: int
    reason: Optional[str] = None


class RotateOut(BaseModel):
    active_version: int
    versions: list[int]


class GrantIn(BaseModel):
    subject: str
    role: str
    city_scope: Optional[str] = None
    station_scope: Optional[str] = None


# ---------------- 应用工厂 ----------------
def create_app(settings: Optional[Settings] = None,
               master_key: Optional[bytes] = None,
               now_fn=None,
               seed_demo: bool = False) -> FastAPI:
    settings = settings or get_settings()

    if master_key is None:
        master_key = load_master_key(settings.master_key_b64)

    engine = create_engine(
        settings.database_url,
        connect_args={"check_same_thread": False}
        if settings.database_url.startswith("sqlite") else {},
        future=True,
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

    keyring = KeyRing(master_key, settings.keyring_path)
    vault = VaultService(keyring, active_version=settings.active_key_version,
                         now_fn=now_fn, retention_days=settings.retention_days)
    audit = AuditLog(genesis=settings.audit_genesis)

    app = FastAPI(title="Vault Privacy Service", version="0.1.0")
    app.state.settings = settings
    app.state.engine = engine
    app.state.SessionLocal = SessionLocal
    app.state.vault = vault
    app.state.audit = audit
    app.state.now = now_fn or (lambda: dt.datetime.utcnow())

    def get_db():
        db = SessionLocal()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def principal_of(db: Session, x_subject: Optional[str]):
        if not x_subject:
            raise HTTPException(status_code=401, detail="missing X-Subject header")
        return load_principal(db, x_subject)

    if seed_demo:
        with SessionLocal() as db:
            for subj, role, city, station in [
                ("admin", "admin", None, None),
                ("ops-zj", "ops", "湛江", None),
                ("ops-gz", "ops", "广州", None),
                ("support-1", "support", "湛江", None),
                ("auditor-1", "auditor", None, None),
                ("partner-1", "partner", None, None),
            ]:
                grant(db, subj, role, city, station)
            db.commit()

    # ---------------- 路由 ----------------
    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "time": app.state.now().isoformat()}

    @app.post("/v1/tokens", response_model=TokenizeOut)
    def tokenize(body: TokenizeIn, db: Session = Depends(get_db),
                 x_subject: Optional[str] = Header(None)):
        p = principal_of(db, x_subject)
        allowed, reason = authorize(p, "vault:tokenize", city=body.city,
                                    station=body.station)
        if not allowed:
            audit.append(db, actor=p.subject, action="tokenize",
                         resource=f"{body.subject_type}:*", outcome="deny",
                         detail={"reason": reason, "city": body.city},
                         ts=app.state.now())
            db.commit()   # 拒绝审计必须落库，不能被后续 rollback 吞掉
            raise HTTPException(status_code=403, detail=reason)

        try:
            res = vault.tokenize(db, body.subject_type, body.value,
                                 body.city, body.station)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))

        if res.created:
            token = db.get(VaultToken, res.token_id)
            register_retention(db, "vault_token", res.token_id,
                               settings.retention_days, token.created_at)
        audit.append(db, actor=p.subject, action="tokenize",
                     resource=f"{body.subject_type}:{res.token_id}",
                     outcome="allow",
                     detail={"created": res.created, "city": body.city},
                     ts=app.state.now())
        return TokenizeOut(token_id=res.token_id, blind_index=res.blind_index,
                           created=res.created)

    @app.post("/v1/tokens/{token_id}/detokenize", response_model=DetokenizeOut)
    def detokenize(token_id: int, db: Session = Depends(get_db),
                   x_subject: Optional[str] = Header(None)):
        p = principal_of(db, x_subject)
        token = db.get(VaultToken, token_id)
        if token is None or token.deleted_at is not None:
            audit.append(db, actor=p.subject, action="detokenize",
                         resource=f"token:{token_id}", outcome="deny",
                         detail={"reason": "not_found"}, ts=app.state.now())
            db.commit()
            raise HTTPException(status_code=404, detail="token_not_found")

        allowed, reason = authorize(p, "vault:detokenize",
                                    city=token.city, station=token.station)
        if not allowed:
            audit.append(db, actor=p.subject, action="detokenize",
                         resource=f"token:{token_id}", outcome="deny",
                         detail={"reason": reason, "city": token.city},
                         ts=app.state.now())
            db.commit()
            status = 422 if reason in {"city_required", "out_of_scope"} else 403
            raise HTTPException(status_code=status, detail=reason)

        value = vault.detokenize(db, token)
        audit.append(db, actor=p.subject, action="detokenize",
                     resource=f"token:{token_id}", outcome="allow",
                     detail={"city": token.city, "key_version": token.key_version},
                     ts=app.state.now())
        return DetokenizeOut(token_id=token.id, subject_type=token.subject_type,
                             value=value)

    @app.post("/v1/mask", response_model=MaskOut)
    def mask(body: MaskIn, db: Session = Depends(get_db),
             x_subject: Optional[str] = Header(None)):
        p = principal_of(db, x_subject)
        allowed, reason = authorize(p, "vault:mask")
        if not allowed:
            raise HTTPException(status_code=403, detail=reason)
        result = mask_text(body.text)
        types: dict[str, int] = {}
        for m in result.matches:
            types[m.type] = types.get(m.type, 0) + 1
        return MaskOut(masked_text=result.masked_text,
                       match_count=len(result.matches), types=types)

    @app.get("/v1/audit/verify", response_model=VerifyOut)
    def audit_verify(db: Session = Depends(get_db),
                     x_subject: Optional[str] = Header(None)):
        p = principal_of(db, x_subject)
        allowed, reason = authorize(p, "audit:verify")
        if not allowed:
            raise HTTPException(status_code=403, detail=reason)
        return VerifyOut(**audit.verify(db))

    @app.post("/v1/retention/cleanup", response_model=CleanupOut)
    def retention_cleanup(db: Session = Depends(get_db),
                          x_subject: Optional[str] = Header(None)):
        p = principal_of(db, x_subject)
        allowed, reason = authorize(p, "retention:run")
        if not allowed:
            raise HTTPException(status_code=403, detail=reason)
        return CleanupOut(**run_cleanup(db, now=app.state.now(), audit=audit))

    @app.post("/v1/keys/rotate", response_model=RotateOut)
    def keys_rotate(db: Session = Depends(get_db),
                    x_subject: Optional[str] = Header(None)):
        p = principal_of(db, x_subject)
        allowed, reason = authorize(p, "rbac:manage")
        if not allowed:
            raise HTTPException(status_code=403, detail=reason)
        info = vault.rotate_key(db)
        audit.append(db, actor=p.subject, action="key_rotate",
                     resource="vault:keys", outcome="allow",
                     detail=info, ts=app.state.now())
        return RotateOut(**info)

    @app.post("/v1/rbac/grant")
    def rbac_grant(body: GrantIn, db: Session = Depends(get_db),
                   x_subject: Optional[str] = Header(None)):
        p = principal_of(db, x_subject)
        allowed, reason = authorize(p, "rbac:manage")
        if not allowed:
            raise HTTPException(status_code=403, detail=reason)
        b = grant(db, body.subject, body.role, body.city_scope, body.station_scope)
        audit.append(db, actor=p.subject, action="rbac_grant",
                     resource=f"rbac:{body.subject}",
                     outcome="allow",
                     detail={"role": body.role, "city_scope": body.city_scope,
                             "station_scope": body.station_scope},
                     ts=app.state.now())
        return {"id": b.id, "subject": b.subject, "role": b.role}

    return app


def _build_default_app() -> FastAPI:
    seed = os.getenv("VAULT_DEMO_SEED", "0") == "1"
    return create_app(seed_demo=seed)


_app_singleton: Optional[FastAPI] = None


def __getattr__(name):
    # 延迟构建：导入模块时不强制要求主密钥，便于测试注入。
    # uvicorn app.main:app 走这里，首次访问时按环境变量构建。
    global _app_singleton
    if name == "app":
        if _app_singleton is None:
            _app_singleton = _build_default_app()
        return _app_singleton
    raise AttributeError(name)
