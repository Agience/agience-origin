"""A sign-in code confirms an address and drops a password nobody proved.

Registration takes no proof of the address. With email verification off, anyone can register a
stranger's address with a password of their own. When the address's holder then signs in with a
mailed code, the code proves the mailbox, not the password: the password is dropped, as the
email-confirm route's `disown` drops it, so it no longer opens the now-confirmed account. Both code
sign-in routes, `/auth/otp/verify` and the local leg `/auth/authorize/otp/verify`, go through the
one confirm helper. An address confirmed before keeps its password.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

_PW = "a-squatters-own-password"


@pytest.fixture
def db_client(origin_app, monkeypatch):
    import origin.routers.auth_router as ar
    from origin import config
    from origin.routers.otp_router import otp_router
    from origin.services import email_service, otp_service

    monkeypatch.setattr(config, "EMAIL_VERIFICATION_ENABLED", False, raising=False)
    monkeypatch.setattr(email_service, "is_configured", lambda: True)
    monkeypatch.setattr(ar, "_mail_send_admitted", lambda request, email, what: "tag")
    codes: dict[str, str] = {}
    monkeypatch.setattr(otp_service, "deliver_otp",
                        lambda email, code, context="": codes.__setitem__(email, code))
    if not any(getattr(r, "path", "") == "/auth/otp/verify" for r in origin_app.routes):
        origin_app.include_router(otp_router)
    with TestClient(origin_app) as c:
        from origin.db.base import Base
        from origin.db.session import get_engine

        Base.metadata.create_all(get_engine())
        c.codes = codes
        yield c


def _person(email: str, *, verified: bool) -> str:
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal
    from origin.services.auth_service import hash_password

    with SessionLocal() as db:
        person = db_persons.create(db, {"email": email, "name": "Person", "email_verified": verified,
                                        "password_hash": hash_password(_PW)})
        db.commit()
        return str(person.id)


def _stored(person_id: str):
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal

    with SessionLocal() as db:
        p = db_persons.get_by_id(db, person_id)
        return bool(p.email_verified), p.password_hash is not None


def _login(client, email: str):
    return client.post("/auth/password/login", json={"identifier": email, "password": _PW})


def _code_sign_in(client, email: str, route: str):
    if route == "otp":
        assert client.post("/auth/otp/request", json={"email": email}).status_code == 200
        return client.post("/auth/otp/verify", json={"email": email, "code": client.codes[email]})
    import origin.routers.auth_router as ar

    state = f"state-{email}"
    ar.pkce_challenges[state] = {"provider": ar._LOCAL_PROVIDER, "client_id": "platform",
                                 "redirect_uri": "http://localhost/callback", "state": "s", "scope": "openid",
                                 "code_challenge": "c", "code_challenge_method": "S256",
                                 "timestamp": datetime.now(timezone.utc)}
    assert client.post("/auth/authorize/otp/request",
                       json={"oauth_state": state, "email": email}).status_code == 200
    return client.post("/auth/authorize/otp/verify",
                       json={"oauth_state": state, "email": email, "code": client.codes[email]})


@pytest.mark.parametrize("route", ["otp", "authorize"])
def test_a_code_sign_in_drops_the_password_set_before_the_address_was_confirmed(db_client, route):
    email = f"holder-{route}@example.com"
    pid = _person(email, verified=False)
    assert _login(db_client, email).status_code == 200, "verification off: the password opens it"

    r = _code_sign_in(db_client, email, route)
    assert r.status_code == 200, r.text
    assert _stored(pid) == (True, False), "the address is confirmed and the password dropped"
    assert _login(db_client, email).status_code == 401


@pytest.mark.parametrize("route", ["otp", "authorize"])
def test_a_confirmed_address_keeps_its_password_through_a_code_sign_in(db_client, route):
    email = f"owner-{route}@example.com"
    pid = _person(email, verified=True)
    assert _code_sign_in(db_client, email, route).status_code == 200
    assert _stored(pid) == (True, True)
    assert _login(db_client, email).status_code == 200
