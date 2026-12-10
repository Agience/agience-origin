"""The identity provider's Shared Signals transmitter says a person's session ended (a CAEP
session-revoked Security Event Token, pushed to `POST /ssf/events`): Origin ends every sign-in of
theirs, so a delegation issued before it is refused here at once and, through the published
not-before list, at every peer at its next poll (prism's `POLL_SECONDS`, inside a minute).

The provider here is a fake issuer, reached only through prism's provider contract."""
from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jose import jwk, jwt

ISS = "https://idp.example"
SESSION_REVOKED = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"


def _keypair():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode()
    pub = jwk.construct(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                        "RS256").to_dict()
    return pem, {**pub, "kid": "k1"}


PEM, PUB = _keypair()


def _event(subject: str, pem: str = PEM) -> str:
    body = {"iss": ISS, "aud": "agience", "iat": int(time.time()), "jti": f"e-{subject}",
            "events": {SESSION_REVOKED: {"subject": {"format": "iss_sub", "iss": ISS, "sub": subject},
                                         "event_timestamp": int(time.time())}}}
    return jwt.encode(body, pem, algorithm="RS256", headers={"kid": "k1", "typ": "secevent+jwt"})


@pytest.fixture
def db_client(origin_app, monkeypatch):
    from origin import config
    from origin.services import shared_signals

    monkeypatch.setattr(config, "IDP_PROVIDER", "oidc", raising=False)
    monkeypatch.setattr(config, "IDP_ISSUER", ISS, raising=False)
    monkeypatch.setattr(config, "IDP_CLIENT_ID", "agience", raising=False)
    monkeypatch.setattr(config, "IDP_CAPABILITIES", "shared_signals", raising=False)
    docs = {f"{ISS}/.well-known/openid-configuration": {"jwks_uri": f"{ISS}/keys"},
            f"{ISS}/keys": {"keys": [PUB]}}
    monkeypatch.setattr(shared_signals, "_fetch_json", lambda url: docs[url])
    shared_signals._keys_cache.clear()
    with TestClient(origin_app) as c:
        from origin.db.base import Base
        from origin.db.session import get_engine

        Base.metadata.create_all(get_engine())
        yield c


def _person(email: str, subject: str) -> str:
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal
    from origin.services.person_service import link_oidc_identity

    with SessionLocal() as db:
        p = db_persons.create(db, {"email": email, "username": email, "name": "T", "email_verified": True})
        db.commit()
        link_oidc_identity(db, user_id=str(p.id), oidc_provider="oidc", oidc_subject=subject)
        db.commit()
        return str(p.id)


def _ended(token: str) -> bool:
    from origin.db.session import SessionLocal
    from origin.services import not_before

    with SessionLocal() as db:
        return not_before.ended(db, jwt.get_unverified_claims(token))


def test_a_session_revoked_event_refuses_a_delegation_issued_before_it(db_client):
    from origin.services.auth_service import issue_delegation_token

    pid = _person("ssf-ended@example.invalid", "00u-ended")
    other = _person("ssf-kept@example.invalid", "00u-kept")
    held = issue_delegation_token("chorus", pid)
    kept = issue_delegation_token("chorus", other)
    assert not _ended(held)

    r = db_client.post("/ssf/events", content=_event("00u-ended"),
                       headers={"Content-Type": "application/secevent+jwt"})
    assert r.status_code == 202, r.text

    assert _ended(held), "a delegation from before the event still holds"
    assert not _ended(kept), "another person's sign-ins ended too"
    published = jwt.get_unverified_claims(db_client.get("/auth/not-before").json()["token"])
    assert pid in {e["sub"] for e in published["entries"]}, "peers are not told of the new bound"


def test_a_forged_event_is_refused_and_ends_nothing(db_client):
    from origin.services.auth_service import issue_delegation_token

    pid = _person("ssf-forged@example.invalid", "00u-forged")
    held = issue_delegation_token("chorus", pid)
    forger, _ = _keypair()
    r = db_client.post("/ssf/events", content=_event("00u-forged", pem=forger),
                       headers={"Content-Type": "application/secevent+jwt"})
    assert r.status_code == 400 and r.json()["err"] == "invalid_request", r.text
    assert not _ended(held)


def test_a_provider_with_no_shared_signals_has_no_receiver(db_client, monkeypatch):
    from origin import config

    monkeypatch.setattr(config, "IDP_CAPABILITIES", None, raising=False)
    r = db_client.post("/ssf/events", content=_event("00u-any"),
                       headers={"Content-Type": "application/secevent+jwt"})
    assert r.status_code == 404, r.text
