"""An account the allow-list no longer admits gets no token, by any sign-in route or by refresh.

The allow-list (`ALLOWED_EMAILS`, `ALLOWED_DOMAINS`, `ALLOWED_GOOGLE_IDS`) is checked when a person
token is minted (`auth_service.person_token_claims`) and on every refresh, through one
`refuse_if_not_admitted`. So an account made before the list narrowed is refused at password
login, at passkey login and when it refreshes, with the 403 the authorize leg gives.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

_PW = "a-long-enough-password"


@pytest.fixture
def db_client(origin_app, monkeypatch):
    import origin.routers.auth_router as ar

    monkeypatch.setattr(ar, "email_verification_required", lambda _email: False)
    with TestClient(origin_app) as c:
        from origin.db.base import Base
        from origin.db.session import get_engine

        Base.metadata.create_all(get_engine())
        yield c


def _make_person(email: str) -> str:
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal
    from origin.services.auth_service import hash_password

    with SessionLocal() as db:
        person = db_persons.create(db, {"email": email, "name": "Person", "email_verified": True,
                                        "password_hash": hash_password(_PW)})
        db.commit()
        return str(person.id)


def _narrow(monkeypatch, *, emails=(), domains=(), google_ids=()):
    from origin import config

    monkeypatch.setattr(config, "ALLOWED_EMAILS", list(emails))
    monkeypatch.setattr(config, "ALLOWED_DOMAINS", list(domains))
    monkeypatch.setattr(config, "ALLOWED_GOOGLE_IDS", list(google_ids))


def _login(client, who: str):
    return client.post("/auth/password/login", json={"identifier": who, "password": _PW})


def _refresh(client, token: str):
    from origin.tests.authority_fixtures import refresh_client

    return client.post("/auth/token", data={"grant_type": "refresh_token", "refresh_token": token,
                                            "client_id": refresh_client(token)})


def _passkey_login(client, monkeypatch, person_id: str):
    from origin.services import passkey_service

    monkeypatch.setattr(passkey_service, "verify_authentication", lambda **_kw: person_id)
    return client.post("/auth/passkey/login-complete", json={"credential": {}, "challenge": "c"})


def test_password_login_refuses_an_account_the_list_no_longer_admits(db_client, monkeypatch):
    from origin.services.auth_service import NOT_ADMITTED_DETAIL

    _make_person("early@old.example")
    assert _login(db_client, "early@old.example").status_code == 200
    _narrow(monkeypatch, domains=["new.example"])
    r = _login(db_client, "early@old.example")
    assert r.status_code == 403 and r.json()["detail"] == NOT_ADMITTED_DETAIL
    assert db_client.post("/auth/password/login", json={
        "identifier": "early@old.example", "password": "the-wrong-password-x"}).status_code == 401, \
        "only the password's holder learns the account is not admitted"


def test_passkey_login_refuses_an_account_the_list_no_longer_admits(db_client, monkeypatch):
    person_id = _make_person("pk@old.example")
    assert _passkey_login(db_client, monkeypatch, person_id).status_code == 200
    _narrow(monkeypatch, emails=["someone@new.example"])
    assert _passkey_login(db_client, monkeypatch, person_id).status_code == 403


def test_a_refresh_token_minted_before_the_list_narrowed_refreshes_nothing(db_client, monkeypatch):
    _make_person("rf@old.example")
    refresh = _login(db_client, "rf@old.example").json()["refresh_token"]
    _narrow(monkeypatch, domains=["new.example"])
    assert _refresh(db_client, refresh).status_code == 403


def test_an_admitted_account_still_signs_in_and_refreshes(db_client, monkeypatch):
    person_id = _make_person("kept@new.example")
    _narrow(monkeypatch, domains=["new.example"])
    r = _login(db_client, "kept@new.example")
    assert r.status_code == 200
    assert _refresh(db_client, r.json()["refresh_token"]).status_code == 200
    assert _passkey_login(db_client, monkeypatch, person_id).status_code == 200


def test_a_linked_google_subject_on_the_list_admits_the_account(db_client, monkeypatch):
    from origin.db import person_identities
    from origin.db.session import SessionLocal

    person_id = _make_person("g@old.example")
    with SessionLocal() as db:
        person_identities.add(db, person_id=person_id, method="oidc", provider="google",
                              subject="google-sub-1", verified=True)
        db.commit()
    _narrow(monkeypatch, google_ids=["google-sub-1"])
    assert _login(db_client, "g@old.example").status_code == 200
    _narrow(monkeypatch, google_ids=["google-sub-2"])
    assert _login(db_client, "g@old.example").status_code == 403
