"""The node's identity provider: Origin's own sign-in, or one upstream provider with Origin's off.

With `IDENTITY_PROVIDER=origin` every local method and every registered provider is offered, as
before. With any other value the chooser and `/auth/providers` offer that provider alone, the
local sign-in and registration routes are refused, and federating to any other provider is refused.
The one `auth.idp.*` provider block is read through prism's adapter for its kind, which turns an org
and an authorization server into the provider's issuer and discovery document.
"""
from __future__ import annotations

import re

import pytest

from origin.tests.fake_identity_kind import KIND
from origin.tests.test_authorize_local_methods import _authorize, _oauth_state


@pytest.fixture
def db_client(origin_app):
    from fastapi.testclient import TestClient

    with TestClient(origin_app) as c:
        from origin.db.base import Base
        from origin.db.session import get_engine

        Base.metadata.create_all(get_engine())
        yield c


@pytest.fixture
def two_providers(monkeypatch):
    """Mail configured, and two upstream providers registered: one the node may name, one not."""
    from origin.services import email_service
    from origin.services.oidc_providers import REGISTERED_PROVIDERS

    monkeypatch.setattr(email_service, "is_configured", lambda: True)
    saved = dict(REGISTERED_PROVIDERS)
    REGISTERED_PROVIDERS.clear()
    REGISTERED_PROVIDERS["idp"] = {"label": "Upstream", "type": "oidc",
                                   "redirect_uri": "http://localhost:8080/auth/callback",
                                   "issuer": "https://idp.example.com/oauth2/default"}
    REGISTERED_PROVIDERS["other"] = {"label": "Other", "type": "oidc",
                                     "redirect_uri": "http://localhost:8080/auth/callback",
                                     "issuer": "https://other.example.com"}
    yield
    REGISTERED_PROVIDERS.clear()
    REGISTERED_PROVIDERS.update(saved)


def _mode(monkeypatch, value):
    from origin import config

    monkeypatch.setattr(config, "IDENTITY_PROVIDER", value)


LOCAL_ROUTES = [
    "/auth/authorize/otp/request", "/auth/authorize/otp/verify", "/auth/authorize/password",
    "/auth/authorize/register", "/auth/register", "/auth/password/login",
    "/auth/password/register", "/auth/password/reset-request", "/auth/password/reset-confirm",
    "/auth/passkey/register-options", "/auth/passkey/login-options",
    "/auth/passkey/login-complete", "/auth/otp/request", "/auth/otp/verify",
]


# -- origin: as before ------------------------------------------------------------------------------

def test_origin_offers_every_local_method_and_every_provider(db_client, two_providers, monkeypatch):
    _mode(monkeypatch, "origin")
    d = db_client.get("/auth/providers").json()
    assert d["identity_provider"] == "origin"
    assert d["password"] is True and d["otp"] is True
    assert sorted(p["name"] for p in d["providers"]) == ["idp", "other"]
    page = _authorize(db_client).text
    assert 'id="pwForm"' in page and 'id="sendForm"' in page
    assert "Continue with Upstream" in page and "Continue with Other" in page


@pytest.mark.parametrize("path", LOCAL_ROUTES)
def test_origin_refuses_no_local_route(db_client, two_providers, monkeypatch, path):
    _mode(monkeypatch, "origin")
    r = db_client.post(path, json={})
    assert not (r.status_code == 403 and r.json().get("detail", "").startswith(
        "This node signs people in through its identity provider")), path


# -- an upstream provider: Origin's sign-in off -----------------------------------------------------

def test_an_upstream_provider_is_the_only_one_offered(db_client, two_providers, monkeypatch):
    _mode(monkeypatch, "idp")
    d = db_client.get("/auth/providers").json()
    assert d["identity_provider"] == "idp"
    assert d["password"] is False and d["otp"] is False
    assert [p["name"] for p in d["providers"]] == ["idp"]


def test_the_chooser_shows_the_provider_alone(db_client, two_providers, monkeypatch):
    _mode(monkeypatch, "idp")
    page = _authorize(db_client).text
    assert "Continue with Upstream" in page
    assert "Continue with Other" not in page
    for form in ('id="pwForm"', 'id="sendForm"', 'id="regForm"', 'id="codeForm"', 'class="sep"'):
        assert form not in page, form


@pytest.mark.parametrize("path", LOCAL_ROUTES)
def test_every_local_sign_in_route_is_refused(db_client, two_providers, monkeypatch, path):
    from origin.services import identity_mode

    _mode(monkeypatch, "idp")
    r = db_client.post(path, json={})
    assert r.status_code == 403, path
    assert r.json() == {"detail": identity_mode.REFUSED_DETAIL}


def test_federating_to_another_provider_is_refused(db_client, two_providers, monkeypatch):
    _mode(monkeypatch, "idp")
    state = _oauth_state(db_client)
    r = db_client.get("/auth/authorize/federate", params={"oauth_state": state, "provider": "other"})
    assert r.status_code == 400
    r = db_client.get("/auth/authorize", params={"provider": "other", "response_type": "code",
                                                 "client_id": "agience-client",
                                                 "redirect_uri": "http://localhost:8080/cb"})
    assert r.status_code == 400


def test_a_named_provider_that_is_not_registered_leaves_no_way_in(db_client, two_providers, monkeypatch):
    """Local sign-in stays off: an incomplete provider configuration does not turn it back on."""
    _mode(monkeypatch, "corpid")
    assert db_client.get("/auth/providers").json()["providers"] == []
    assert _authorize(db_client).status_code == 400
    assert db_client.post("/auth/password/login", json={}).status_code == 403


def test_oidc_names_the_custom_provider(monkeypatch):
    from origin import config
    from origin.services import identity_mode

    monkeypatch.setattr(config, "IDENTITY_PROVIDER", " OIDC ")
    monkeypatch.setattr(config, "CUSTOM_OIDC_NAME", "corp")
    assert identity_mode.external_provider() == "corp"
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "")
    assert identity_mode.external_provider() is None


# -- the generic provider block, read through prism ---------------------------------------------

_OTHERS = ("GOOGLE_OAUTH_CLIENT_ID", "MICROSOFT_ENTRA_CLIENT_ID", "AUTH0_DOMAIN", "CUSTOM_OIDC_NAME")


def _idp(monkeypatch, **values):
    from origin import config

    for key in _OTHERS:
        monkeypatch.setattr(config, key, None)
    for key in ("PROVIDER", "LABEL", "ORG", "AUTHORIZATION_SERVER", "ISSUER", "CLIENT_ID",
                "CLIENT_SECRET", "REDIRECT_URI"):
        monkeypatch.setattr(config, f"IDP_{key}", values.get(key.lower()))


@pytest.fixture
def registry():
    from origin.services import oidc_providers

    saved = dict(oidc_providers.REGISTERED_PROVIDERS)
    yield oidc_providers
    oidc_providers.REGISTERED_PROVIDERS.clear()
    oidc_providers.REGISTERED_PROVIDERS.update(saved)


@pytest.mark.parametrize("org,server,issuer", [
    ("https://corp.example.com", "aus1", "https://corp.example.com/oauth2/aus1"),
    ("corp.example.com/", None, "https://corp.example.com/oauth2/default"),
    ("https://corp.example.com/", " ", "https://corp.example.com/oauth2/default"),
])
def test_the_block_registers_its_kind_with_the_adapter_s_issuer(monkeypatch, registry, org, server, issuer):
    _idp(monkeypatch, provider=KIND, org=org, authorization_server=server, client_id="client-1",
         redirect_uri="http://localhost:8080/auth/callback")
    registry.reload_oauth_providers()
    assert list(registry.REGISTERED_PROVIDERS) == [KIND]
    meta = registry.REGISTERED_PROVIDERS[KIND]
    assert meta["issuer"] == issuer
    assert meta["label"] == "Corpid"
    client = registry.oauth.create_client(KIND)
    assert client._server_metadata_url == f"{issuer}/.well-known/openid-configuration"


def test_an_explicit_issuer_and_label_win(monkeypatch, registry):
    _idp(monkeypatch, provider=KIND, org="https://corp.example.com", issuer="https://login.acme.example/",
         label="Acme", client_id="client-1", redirect_uri="http://localhost:8080/auth/callback")
    registry.reload_oauth_providers()
    meta = registry.REGISTERED_PROVIDERS[KIND]
    assert (meta["issuer"], meta["label"]) == ("https://login.acme.example", "Acme")


def test_a_block_with_no_client_id_or_one_prism_refuses_registers_nothing(monkeypatch, registry):
    _idp(monkeypatch, provider=KIND, org="https://corp.example.com", redirect_uri="http://x/cb")
    registry.reload_oauth_providers()
    assert KIND not in registry.REGISTERED_PROVIDERS
    _idp(monkeypatch, provider="no-such-kind", org="https://acme.example", client_id="c",
         redirect_uri="http://x/cb")
    registry.reload_oauth_providers()
    assert registry.REGISTERED_PROVIDERS == {}


def test_the_setting_is_one_an_operator_can_set():
    from origin import config

    for key in ("auth.identity_provider", "auth.idp.provider", "auth.idp.label", "auth.idp.org",
                "auth.idp.authorization_server", "auth.idp.issuer", "auth.idp.client_id",
                "auth.idp.client_secret", "auth.idp.redirect_uri"):
        assert key in config._SETTING_MAP, key
    assert re.fullmatch(r"[A-Z_]+", config._SETTING_MAP["auth.identity_provider"][0])
