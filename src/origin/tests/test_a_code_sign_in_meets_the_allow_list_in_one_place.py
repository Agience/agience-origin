"""Both code sign-in routes meet the allow-list in one place.

`/auth/otp/verify` and the local leg `/auth/authorize/otp/verify` both verify the code through
`otp_service.verify_otp`, which finds the person through `get_or_create_user_by_email`, and that is
where an address the allow-list does not admit is refused. A code requested while the address was
admitted and used after the list narrowed opens nothing on either route, and the refusal is that
one function's.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient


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


@pytest.fixture
def refusals(monkeypatch):
    """Each address `get_or_create_user_by_email` refused."""
    from origin.services import person_service

    real = person_service.get_or_create_user_by_email
    seen: list[str] = []

    def spy(db, email):
        try:
            return real(db, email)
        except PermissionError:
            seen.append(email)
            raise

    monkeypatch.setattr(person_service, "get_or_create_user_by_email", spy)
    return seen


def _admit_only(monkeypatch, *emails):
    from origin import config

    monkeypatch.setattr(config, "ALLOWED_EMAILS", list(emails))
    monkeypatch.setattr(config, "ALLOWED_DOMAINS", [])
    monkeypatch.setattr(config, "ALLOWED_GOOGLE_IDS", [])


def _person(email: str) -> None:
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal

    with SessionLocal() as db:
        db_persons.create(db, {"email": email, "name": "Person", "email_verified": True})
        db.commit()


def _request(client, email: str, route: str):
    """Ask for a code for an account at `email`; returns the call that verifies it."""
    _person(email)
    if route == "otp":
        assert client.post("/auth/otp/request", json={"email": email}).status_code == 200
        return lambda: client.post("/auth/otp/verify",
                                   json={"email": email, "code": client.codes[email]})
    import origin.routers.auth_router as ar

    state = f"state-{email}"
    ar.pkce_challenges[state] = {"provider": ar._LOCAL_PROVIDER, "client_id": "platform",
                                 "redirect_uri": "http://localhost/callback", "state": "s",
                                 "scope": "openid", "code_challenge": "c",
                                 "code_challenge_method": "S256",
                                 "timestamp": datetime.now(timezone.utc)}
    assert client.post("/auth/authorize/otp/request",
                       json={"oauth_state": state, "email": email}).status_code == 200
    return lambda: client.post("/auth/authorize/otp/verify",
                               json={"oauth_state": state, "email": email,
                                     "code": client.codes[email]})


@pytest.mark.parametrize("route", ["otp", "authorize"])
def test_a_code_used_after_the_list_narrowed_opens_nothing(db_client, refusals, monkeypatch, route):
    email = f"narrowed-{route}@example.com"
    verify = _request(db_client, email, route)
    _admit_only(monkeypatch, "someone-else@example.com")

    r = verify()
    assert r.status_code == 401, r.text
    assert "access_token" not in r.text and "redirect" not in r.json()
    assert refusals == [email], "the one refusal is get_or_create_user_by_email's"


@pytest.mark.parametrize("route", ["otp", "authorize"])
def test_an_admitted_address_signs_in_by_code_on_both_routes(db_client, refusals, monkeypatch,
                                                            route):
    email = f"admitted-{route}@example.com"
    verify = _request(db_client, email, route)
    _admit_only(monkeypatch, email)

    assert verify().status_code == 200
    assert refusals == []


def test_the_local_leg_has_no_allow_list_check_of_its_own():
    """The local leg leaves the allow-list to `verify_otp`: its own source names no check."""
    import inspect

    import origin.routers.auth_router as ar

    source = inspect.getsource(ar.authorize_local_otp_verify)
    assert "refuse_if_not_admitted(" not in source
    assert "is_person_allowed(" not in source
