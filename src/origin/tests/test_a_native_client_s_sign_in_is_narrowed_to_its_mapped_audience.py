"""A first-party native client's sign-in is narrowed to the audience the operator maps it to.

`NARROW_CLIENTS` names, for a native client such as mantle-login, the one narrow audience its sign-in
is for, whatever loopback callback its code is delivered to (review 12: a redirect never makes
itself an audience). Its token is a delegation narrowed to that audience, with a refresh token of
its own family, bound to the client and the audience; a facet's narrowing (a browser page) has
none. The refresh keeps the narrowing, ends when the operator unmaps the client, and a revoked
family refreshes nothing.
"""
from __future__ import annotations

import base64
import hashlib

import pytest
from jose import jwt as jose_jwt

from origin.tests import authority_fixtures as af
from origin.tests import test_a_sign_in_method_changes_only_with_a_fresh_step_up as t

custody_client = t.custody_client

CLI = "agience-cli"
CALLBACK = "http://127.0.0.1:53134/callback"


@pytest.fixture
def native(monkeypatch):
    from origin import config

    monkeypatch.setattr(config, "PLATFORM_CLIENT_IDS", [CLI], raising=False)
    monkeypatch.setattr(config, "CLIENT_REDIRECT_URIS", {CLI: [CALLBACK]}, raising=False)
    monkeypatch.setattr(config, "NARROW_CLIENTS", {CLI: "mantle"}, raising=False)
    monkeypatch.setattr(config, "NARROW_CLIENTS_MALFORMED", False, raising=False)
    monkeypatch.setattr(config, "NARROW_FACETS", [], raising=False)
    return config


def _sign_in(c, client_id=CLI, redirect=CALLBACK):
    from origin.routers import auth_router

    alice, _tok = af.person("Alice", email="alice@team.test")
    t._identity(alice, "google", "alice-google")
    verifier = "v" * 48
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()) \
        .rstrip(b"=").decode()
    code = t._code("google", "alice-google", "alice@team.test", redirect=redirect)
    auth_router.authorization_codes[code].update(
        {"code_challenge": challenge, "code_challenge_method": "S256", "client_id": client_id})
    return c.post("/auth/token", data={"grant_type": "authorization_code", "code": code,
                                       "redirect_uri": redirect, "client_id": client_id,
                                       "code_verifier": verifier})


def _refresh(c, token, client_id=CLI):
    return c.post("/auth/token", data={"grant_type": "refresh_token", "refresh_token": token,
                                       "client_id": client_id})


def _claims(answer):
    return jose_jwt.get_unverified_claims(answer["access_token"])


def test_a_mapped_client_s_sign_in_is_narrowed_to_its_audience_with_a_refresh(custody_client,
                                                                               native):
    r = _sign_in(custody_client)
    assert r.status_code == 200, r.text
    body = r.json()
    claims = _claims(body)
    assert claims["aud"] == "mantle" and claims["act"] == {"sub": "mantle"}
    assert claims["principal_type"] == "delegation" and claims["narrowed"] is True
    assert claims["scope"] == "mantle:home"
    assert "email" not in claims and "roles" not in claims
    assert body["refresh_token"]


def test_its_refresh_keeps_the_narrowing_and_rotates(custody_client, native):
    first = _sign_in(custody_client).json()
    r = _refresh(custody_client, first["refresh_token"])
    assert r.status_code == 200, r.text
    nxt = r.json()
    assert _claims(nxt)["aud"] == "mantle" and _claims(nxt)["scope"] == "mantle:home"
    assert nxt["refresh_token"] != first["refresh_token"]
    # The used one, presented again, is theft: the family is revoked, the new one with it.
    assert _refresh(custody_client, first["refresh_token"]).status_code == 400
    assert _refresh(custody_client, nxt["refresh_token"]).status_code == 400


def test_a_revoked_family_refreshes_nothing(custody_client, native):
    first = _sign_in(custody_client).json()
    out = custody_client.post("/auth/sign-out", data={"refresh_token": first["refresh_token"]})
    assert out.status_code == 200, out.text
    assert _refresh(custody_client, first["refresh_token"]).status_code == 400


def test_unmapping_the_client_ends_its_sign_in(custody_client, native, monkeypatch):
    first = _sign_in(custody_client).json()
    monkeypatch.setattr(native, "NARROW_CLIENTS", {}, raising=False)
    assert _refresh(custody_client, first["refresh_token"]).status_code == 400


def test_another_client_cannot_refresh_it(custody_client, native):
    first = _sign_in(custody_client).json()
    assert _refresh(custody_client, first["refresh_token"], client_id="platform").status_code == 400


def test_a_malformed_mapping_maps_no_client(custody_client, native, monkeypatch):
    from origin import config

    monkeypatch.setenv("NARROW_CLIENTS", '{"agience-cli": ["mantle"]}')
    assert config._narrow_clients_from_env() == {} and config.NARROW_CLIENTS_MALFORMED
    monkeypatch.setattr(config, "NARROW_CLIENTS", {CLI: "mantle"}, raising=False)
    # Malformed closes the mapping, so the loopback sign-in is a facet like any other: none.
    r = _sign_in(custody_client)
    assert r.status_code == 400 and "facet" in r.text


def test_a_client_mapped_to_no_narrow_audience_gets_nothing(custody_client, native, monkeypatch):
    from origin.services import auth_service

    monkeypatch.setattr(native, "NARROW_CLIENTS", {CLI: "platform:admin"}, raising=False)
    assert auth_service.client_audience(CLI) is None
    assert _sign_in(custody_client).status_code == 400


def test_a_facet_narrowing_still_has_no_refresh(custody_client, native, monkeypatch):
    monkeypatch.setattr(native, "FACET_URIS", ["https://my.test", "https://aria.test"],
                        raising=False)
    monkeypatch.setattr(native, "APP_URI", "https://my.test", raising=False)
    monkeypatch.setattr(native, "NARROW_FACETS", ["https://aria.test"], raising=False)
    r = _sign_in(custody_client, client_id=native.PLATFORM_CLIENT_ID,
                 redirect="https://aria.test/cb")
    assert r.status_code == 200, r.text
    assert "refresh_token" not in r.json()
