"""Crystal exchanges a delegation narrowed to the person's desktop relay, and nothing else does (B-892).

The relay is a narrow audience (`relay`, scope `relay:host`) with no server of its own: Crystal hosts
it (`config.NARROW_HOSTS`). Crystal, signing as itself, exchanges that delegation for its own server
delegation, which keeps the narrowing and the `relay:host` scope, so Mantle lets it write the
person's relay server artifact and nothing more. Any other service is refused.
"""
from __future__ import annotations

import time
from types import SimpleNamespace as NS
from unittest.mock import ANY, patch

import pytest
from fastapi.testclient import TestClient

USER = "user-relay-1"


@pytest.fixture(autouse=True)
def _tables(client):
    from origin.db.base import Base
    from origin.db.session import get_engine
    Base.metadata.create_all(get_engine())
    yield


def _relay_narrowed():
    return {"sub": USER, "exp": time.time() + 3600, "aud": "relay",
            "principal_type": "delegation", "narrowed": True, "act": {"sub": "relay"},
            "scope": "relay:host"}


def _exchange(client, origin_app, signer, server_client_id, real=False):
    from origin.routers import auth_router
    from origin.services.dependencies import AuthContext, get_auth

    origin_app.dependency_overrides[get_auth] = lambda: AuthContext(
        principal_id=signer, principal_type="service", user_id=None)
    try:
        with patch.object(auth_router, "verify_token", return_value=_relay_narrowed()), \
                patch("origin.service_identity.get_host_id", lambda: "host-1"):
            if real:
                return client.post("/internal/delegation-token", json={
                    "server_client_id": server_client_id, "subject_token": "t"}), None
            with patch.object(auth_router, "origin_auth_service") as svc:
                svc.issue_delegation_token.return_value = "minted-jwt"
                return client.post("/internal/delegation-token", json={
                    "server_client_id": server_client_id, "subject_token": "t"}), svc
    finally:
        origin_app.dependency_overrides.pop(get_auth, None)


def test_crystal_gets_its_server_delegation_with_the_relay_scope(client: TestClient, origin_app):
    resp, svc = _exchange(client, origin_app, "crystal", "agience-server-crystal")
    assert resp.status_code == 200, resp.text
    svc.issue_delegation_token.assert_called_once_with(
        "agience-server-crystal", USER, 300, signer="crystal", jti=ANY, narrowed_scope="relay:host")


def test_the_minted_delegation_is_one_mantle_bounds_to_the_relay_artifact(client: TestClient,
                                                                          origin_app):
    from jose import jwt as jose_jwt

    resp, _ = _exchange(client, origin_app, "crystal", "agience-server-crystal", real=True)
    assert resp.status_code == 200, resp.text
    claims = jose_jwt.get_unverified_claims(resp.json()["token"])
    assert claims["sub"] == USER and claims["aud"] == "mantle"
    assert claims["act"] == {"sub": "agience-server-crystal", "iss": "crystal"}
    assert claims["narrowed"] is True and claims["scope"] == "relay:host"
    # What Mantle checks (`dependencies.is_relay_host`): narrowed, addressed to Mantle, acted by
    # Crystal's server, scope `relay:host` alone.
    auth = NS(narrowed=claims["narrowed"], delegation_aud=claims["aud"],
              actor=claims["act"]["sub"], scope=claims["scope"])
    assert auth.actor == "agience-server-crystal" and auth.scope.split() == ["relay:host"]


@pytest.mark.parametrize("signer", ["lumen", "sage", "iris", "ember", "mantle", "chorus"])
def test_no_other_service_exchanges_the_relay_delegation(client: TestClient, origin_app, signer):
    resp, svc = _exchange(client, origin_app, signer, f"agience-server-{signer}")
    assert resp.status_code == 403, (signer, resp.text)
    svc.issue_delegation_token.assert_not_called()


def test_crystal_cannot_name_another_server_for_it(client: TestClient, origin_app):
    resp, svc = _exchange(client, origin_app, "crystal", "agience-server-lumen")
    assert resp.status_code == 403
    svc.issue_delegation_token.assert_not_called()


def test_the_relay_is_hosted_by_crystal_alone():
    from origin import config
    assert config.NARROW_HOSTS == {"relay": "crystal"}
    assert "relay" in config.NARROW_AUDIENCES and "relay" not in config.PERSONA_AUDIENCES
