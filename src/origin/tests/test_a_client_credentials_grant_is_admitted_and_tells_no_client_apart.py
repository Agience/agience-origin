"""The client_credentials grant spends a key derivation, so it is admitted like every route that
spends one, and an unknown client spends one too and gets the same answer as a wrong secret.

An unknown client_id returned at once, with its own text, so the time and the words both said
whether a client existed.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import bcrypt
import pytest
from fastapi.testclient import TestClient

from origin.routers import auth_router
from origin.services import auth_service
from origin.services.dependencies import AuthContext
from origin.tests.test_router_auth import _make_app

FORM = {"grant_type": "client_credentials", "client_id": "c-1", "client_secret": "wrong"}


@pytest.fixture
def client():
    return TestClient(_make_app(AuthContext()))


@pytest.fixture
def derivations(monkeypatch):
    """Every bcrypt check the grant runs, by the hash it compares against."""
    seen = []
    real = bcrypt.checkpw

    def checkpw(secret, hashed):
        seen.append(hashed)
        return real(secret, hashed)

    monkeypatch.setattr(auth_router.bcrypt, "checkpw", checkpw)
    return seen


def _known(secret: str):
    return SimpleNamespace(id="sc-1", client_id="c-1", is_active=True,
                           secret_hash=bcrypt.hashpw(secret.encode(), bcrypt.gensalt(4)).decode())


def test_an_unknown_client_spends_one_derivation_and_gets_a_wrong_secret_s_answer(client, derivations):
    with patch.object(auth_router.db_server_credentials, "get_by_client_id", return_value=None):
        unknown = client.post("/auth/token", data=FORM)
    assert len(derivations) == 1
    with patch.object(auth_router.db_server_credentials, "get_by_client_id", return_value=_known("right")):
        wrong = client.post("/auth/token", data=FORM)
    assert len(derivations) == 2
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()


def test_an_inactive_client_answers_as_an_unknown_one(client, derivations):
    inactive = _known("wrong")
    inactive.is_active = False
    with patch.object(auth_router.db_server_credentials, "get_by_client_id", return_value=inactive):
        resp = client.post("/auth/token", data=FORM)
    assert resp.status_code == 401 and len(derivations) == 1
    assert resp.json()["error"] == "invalid_client"


def test_the_grant_is_refused_while_admission_is_full(client, derivations, monkeypatch):
    def full(_client):
        raise auth_service.KdfRefused(503, "busy, try again shortly", "busy")

    monkeypatch.setattr(auth_service, "kdf_admit", full)
    with patch.object(auth_router.db_server_credentials, "get_by_client_id", return_value=_known("wrong")):
        resp = client.post("/auth/token", data=FORM)
    assert resp.status_code == 503 and resp.headers.get("Retry-After")
    assert derivations == [], "a refused grant spent a derivation"


def test_a_client_with_too_many_in_flight_is_refused(client, derivations, monkeypatch):
    def capped(_client):
        raise auth_service.KdfRefused(429, "too many requests in flight", "too_many_in_flight")

    monkeypatch.setattr(auth_service, "kdf_admit", capped)
    resp = client.post("/auth/token", data=FORM)
    assert resp.status_code == 429 and derivations == []
