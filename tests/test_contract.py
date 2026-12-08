"""AC-8：服务可启动、契约稳定、OpenAPI 可导出。"""
from __future__ import annotations

from tests.conftest import ADMIN


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_openapi_generates(client):
    r = client.get("/openapi.json")
    assert r.status_code == 200
    paths = r.json()["paths"]
    for p in ["/v1/tokens", "/v1/tokens/{token_id}/detokenize",
              "/v1/mask", "/v1/audit/verify", "/v1/retention/cleanup"]:
        assert p in paths


def test_detokenize_unknown_token_404(client):
    r = client.post("/v1/tokens/99999/detokenize", headers=ADMIN)
    assert r.status_code == 404


def test_cleanup_requires_admin(client):
    from tests.conftest import OPS_ZJ, PARTNER
    assert client.post("/v1/retention/cleanup", headers=OPS_ZJ).status_code == 403
    assert client.post("/v1/retention/cleanup", headers=PARTNER).status_code == 403


def test_verify_requires_permission(client):
    from tests.conftest import PARTNER
    assert client.get("/v1/audit/verify", headers=PARTNER).status_code == 403
