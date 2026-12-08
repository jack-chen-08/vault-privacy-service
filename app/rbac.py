"""RBAC：用户 × 角色 × 城市/站点 作用域。

角色按运营实际分工设定（5 类），权限为细粒度字符串：
  admin    全权（全域）
  ops      运营：tokenize / detokenize / 保留策略查看
  support  客服：tokenize / 脱敏展示（不可解盲）
  auditor  审计：只读审计与校验、保留策略查看
  partner  外部合作方：仅脱敏展示
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import RoleBinding

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"vault:tokenize", "vault:detokenize", "vault:mask",
              "audit:read", "audit:verify", "retention:run", "retention:read",
              "rbac:manage"},
    "ops": {"vault:tokenize", "vault:detokenize", "retention:read"},
    "support": {"vault:tokenize", "vault:mask"},
    "auditor": {"audit:read", "audit:verify", "retention:read"},
    "partner": {"vault:mask"},
}

# 权限 → 是否要求城市作用域匹配
SCOPED_PERMISSIONS = {"vault:tokenize", "vault:detokenize"}


@dataclass
class Principal:
    subject: str
    roles: list[str]
    city_scopes: list[Optional[str]]   # None 表示全域
    station_scopes: list[Optional[str]]

    def permissions(self) -> set[str]:
        perms: set[str] = set()
        for r in self.roles:
            perms |= ROLE_PERMISSIONS.get(r, set())
        return perms

    def is_global(self) -> bool:
        return any(c is None for c in self.city_scopes)


def load_principal(session: Session, subject: str) -> Principal:
    rows = session.execute(
        select(RoleBinding).where(RoleBinding.subject == subject)
    ).scalars().all()
    if not rows:
        return Principal(subject=subject, roles=[], city_scopes=[], station_scopes=[])
    return Principal(
        subject=subject,
        roles=sorted({r.role for r in rows}),
        city_scopes=[r.city_scope for r in rows],
        station_scopes=[r.station_scope for r in rows],
    )


def authorize(principal: Principal, permission: str,
              city: Optional[str] = None,
              station: Optional[str] = None) -> tuple[bool, str]:
    """返回 (allowed, reason)。reason 用于审计与 403 响应体。"""
    if permission not in principal.permissions():
        return False, "permission_denied"
    if permission in SCOPED_PERMISSIONS:
        if principal.is_global():
            return True, "ok_global"
        if city is None:
            return False, "city_required"
        # 城市匹配 + 站点匹配（站点作用域为 None 表示该城市内全站点）
        for c, s in zip(principal.city_scopes, principal.station_scopes):
            if c is not None and c == city:
                if s is None or station is None or s == station:
                    return True, "ok_scoped"
        return False, "out_of_scope"
    return True, "ok_unscoped"


def grant(session: Session, subject: str, role: str,
          city_scope: Optional[str] = None,
          station_scope: Optional[str] = None) -> RoleBinding:
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"unknown role {role}")
    binding = RoleBinding(subject=subject, role=role,
                          city_scope=city_scope, station_scope=station_scope)
    session.add(binding)
    session.flush()
    return binding
