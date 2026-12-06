"""A password reset ends every sign-in made before it: a refresh token from before the reset is
refused at `/auth/token`, and an access token from before it is refused, whoever holds them. Many
a reset is made because someone else holds a sign-in. Every path that ends all of a person's
sign-ins (sign-out everywhere on Origin and on the notes page, a reset, deactivation) goes through
`sign_ins.end_all_sign_ins`."""

from __future__ import annotations

import ast
import pathlib
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

_OLD = "the-old-password-1"
_NEW = "the-new-password-2"
_EMAIL = "reset-ends@example.invalid"


@pytest.fixture
def db_client(origin_app):
    with TestClient(origin_app) as c:
        from origin.db.base import Base
        from origin.db.session import get_engine

        Base.metadata.create_all(get_engine())
        yield c


def _rc(token):
    from origin.tests.authority_fixtures import refresh_client
    return refresh_client(token)


def test_a_reset_refuses_the_refresh_and_access_tokens_from_before_it(db_client, monkeypatch):
    import origin.routers.auth_router as ar
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal
    from origin.services import email_service
    from origin.services.auth_service import hash_password

    with SessionLocal() as db:
        db_persons.create(db, {"email": _EMAIL, "username": _EMAIL, "name": "T",
                               "email_verified": True, "password_hash": hash_password(_OLD)})
        db.commit()
    links: list[str] = []
    monkeypatch.setattr(email_service, "is_configured", lambda: True)
    monkeypatch.setattr(email_service, "send_password_reset",
                        lambda to, url, context="": links.append(url))
    monkeypatch.setattr(ar, "_mail_send_admitted", lambda request, e, what: "tag")

    held = db_client.post("/auth/password/login", json={"identifier": _EMAIL, "password": _OLD})
    assert held.status_code == 200, held.text
    access, refresh = held.json()["access_token"], held.json()["refresh_token"]
    me = db_client.get("/auth/userinfo", headers={"Authorization": "Bearer " + access})
    assert me.status_code == 200, me.text

    assert db_client.post("/auth/password/reset-request", json={"email": _EMAIL}).status_code == 200
    token = parse_qs(urlparse(links[0]).query)["token"][0]
    r = db_client.post("/auth/password/reset-confirm", json={"token": token, "new_password": _NEW})
    assert r.status_code == 200, r.text

    r = db_client.post("/auth/token", data={"grant_type": "refresh_token", "refresh_token": refresh,
                                            "client_id": _rc(refresh)})
    assert r.status_code == 400, r.text
    me = db_client.get("/auth/userinfo", headers={"Authorization": "Bearer " + access})
    assert me.status_code == 401, me.text


def test_every_end_of_all_sign_ins_goes_through_one_function():
    """Ending a person's Origin sessions and their not-before (`not_before.end_all`) is done in
    `sign_ins.end_all_sign_ins` only, so no path ends some of a person's sign-ins and not the rest.
    (A refresh refused for a deactivated person revokes that person's refresh tokens on the spot:
    a check at refresh time, not an end of every sign-in.)"""
    src = pathlib.Path(__file__).resolve().parents[1]
    callers = []
    for path in src.rglob("*.py"):
        if "tests" in path.parts or path.name == "sign_ins.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            owner = getattr(node.func.value, "id", "")
            if ((owner == "origin_session" and node.func.attr == "revoke_person")
                    or (owner in ("not_before", "_not_before") and node.func.attr == "end_all")):
                callers.append("%s:%d" % (path.relative_to(src), node.lineno))
    assert not callers, callers
