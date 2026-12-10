"""Universal Logout: the identity provider's global token revocation call for a person ends their
sign-ins at Origin and moves their not-before bound, so a delegation issued before it is refused
here at once and at every peer at its next poll of `/auth/not-before` (every 15 s, well within a
minute). The call is authenticated by a server credential with the `universal_logout` scope and
reaches only the people the provider signs in.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import pytest
from fastapi.testclient import TestClient
from jose import jwt

PATH = "/auth/global-token-revocation"
SECRET = "logout-secret-0123456789"


@pytest.fixture
def db_client(origin_app):
    with TestClient(origin_app) as c:
        from origin.db.base import Base
        from origin.db.session import get_engine

        Base.metadata.create_all(get_engine())
        yield c


def _person(email: str) -> str:
    from origin.db import persons
    from origin.db.session import SessionLocal

    with SessionLocal() as db:
        p = persons.create(db, {"email": email, "name": "Someone", "email_verified": True})
        db.commit()
        return str(p.id)


def _identity(pid: str, provider: str, subject: str) -> None:
    from origin.db import person_identities
    from origin.db.session import SessionLocal

    with SessionLocal() as db:
        person_identities.add(db, person_id=pid, method="oidc", provider=provider, subject=subject,
                              verified=True)
        db.commit()


def _credential(client_id: str, scopes=("universal_logout",), active: bool = True) -> dict:
    from origin.db import server_credentials
    from origin.db.session import SessionLocal

    owner = _person(f"owner-{client_id}@example.com")
    with SessionLocal() as db:
        server_credentials.create(db, {
            "client_id": client_id, "name": client_id, "authority": "test", "host_id": uuid.uuid4(),
            "server_id": uuid.uuid4(), "user_id": uuid.UUID(owner), "scopes": list(scopes),
            "resource_filters": {}, "is_active": active,
            "secret_hash": bcrypt.hashpw(SECRET.encode(), bcrypt.gensalt(4)).decode(),
        })
        db.commit()
    return {"Authorization": f"Bearer {client_id}:{SECRET}"}


def _delegation(pid: str, jti: str) -> None:
    from origin.db.session import SessionLocal
    from origin.models.agent_approval import AgentApproval

    with SessionLocal() as db:
        db.add(AgentApproval(jti=jti, grant_id="g-" + jti, person=pid, agent="a1", session_jkt="k1",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
        db.commit()


def test_the_provider_s_logout_call_refuses_the_person_s_live_delegation(db_client):
    from origin.db.session import SessionLocal
    from origin.models.agent_approval import AgentApproval
    from origin.services import not_before

    c = db_client
    h = _credential("idp-logout")
    pid = _person("leaver@example.com")
    _identity(pid, "scim:idp-logout", "00u-leaver")
    _delegation(pid, "appr-live")
    issued = {"sub": pid, "iat": int(time.time()) - 5}
    with SessionLocal() as db:
        assert not not_before.ended(db, issued)

    r = c.post(PATH, headers=h, json={"sub_id": {"format": "iss_sub", "iss": "https://idp.example.invalid",
                                                 "sub": "00u-leaver"}})
    assert r.status_code == 204, r.text

    with SessionLocal() as db:
        # Origin refuses the earlier token and its delegation at once.
        assert not_before.ended(db, issued)
        assert not_before.ended(db, issued, refresh=True)
        assert db.get(AgentApproval, "appr-live").revoked_at is not None
    # Every peer reads the bound at its next poll of the signed list.
    feed = c.get("/auth/not-before?after=0")
    assert feed.status_code == 200
    assert pid in {e["sub"] for e in jwt.get_unverified_claims(feed.json()["token"])["entries"]}


def test_the_call_names_a_person_by_email_among_those_the_provider_signs_in(db_client):
    from origin.db.session import SessionLocal
    from origin.services import not_before

    c = db_client
    h = _credential("idp-email")
    pid = _person("by-email@example.com")
    _identity(pid, "scim:idp-email", "00u-email")
    issued = {"sub": pid, "iat": int(time.time()) - 5}
    r = c.post(PATH, headers=h, json={"sub_id": {"format": "email", "email": "by-email@example.com"}})
    assert r.status_code == 204, r.text
    with SessionLocal() as db:
        assert not_before.ended(db, issued)


def test_a_person_another_provider_signs_in_is_unknown_to_it(db_client):
    from origin.db.session import SessionLocal
    from origin.services import not_before

    c = db_client
    h = _credential("idp-mine")
    pid = _person("theirs@example.com")
    _identity(pid, "scim:idp-theirs", "00u-theirs")
    issued = {"sub": pid, "iat": int(time.time()) - 5}
    for sub_id in ({"format": "iss_sub", "iss": "x", "sub": "00u-theirs"},
                   {"format": "email", "email": "theirs@example.com"},
                   {"format": "iss_sub", "iss": "x", "sub": "00u-nobody"}):
        assert c.post(PATH, headers=h, json={"sub_id": sub_id}).status_code == 404
    with SessionLocal() as db:
        assert not not_before.ended(db, issued)


def test_a_request_it_cannot_read_is_refused(db_client):
    c = db_client
    h = _credential("idp-bad")
    assert c.post(PATH, headers=h, json={"sub_id": {"format": "phone_number", "phone_number": "+1"}}).status_code == 400
    assert c.post(PATH, headers=h, json={}).status_code == 400
    assert c.post(PATH, headers={**h, "Content-Type": "application/json"}, content=b"not json").status_code == 400


def test_only_an_active_universal_logout_credential_is_taken(db_client):
    c = db_client
    pid = _person("kept@example.com")
    _identity(pid, "scim:idp-scim-only", "00u-kept")
    body = {"sub_id": {"format": "iss_sub", "iss": "x", "sub": "00u-kept"}}
    assert c.post(PATH, json=body).status_code == 401
    assert c.post(PATH, headers=_credential("idp-scim-only", scopes=("scim",)), json=body).status_code == 401
    assert c.post(PATH, headers=_credential("idp-off", active=False), json=body).status_code == 401
    assert c.post(PATH, headers={"Authorization": "Bearer idp-off:wrong"}, json=body).status_code == 401
