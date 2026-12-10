"""Both password sign-in routes prove the password through one `_prove_password`, so an unverified
account gets the same refusal from each: the same 403 body, whose `error` tells the page a link was
mailed, and a link bound to the browser's nonce that signs that browser in with no password.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from .test_authorize_local_methods import _make_person, _oauth_state, db_client, local_only  # noqa: F401

_PW = "correct-horse-battery"


def _refused_and_link(db_client, url, body):
    sent = MagicMock()
    with patch("origin.routers.auth_router.email_verification_required", return_value=True), \
            patch("origin.routers.auth_router.email_service.send_email_verification", sent):
        r = db_client.post(url, json=body)
    assert sent.call_count == 1, "the refusal mails a fresh link"
    return r, parse_qs(urlparse(sent.call_args.args[1]).query)["token"][0]


def test_both_routes_give_the_same_refusal_and_a_link_that_signs_the_browser_in(db_client, local_only):
    _make_person(email="direct@example.com", email_verified=False, password=_PW)
    _make_person(email="authorize@example.com", email_verified=False, password=_PW)

    direct, direct_token = _refused_and_link(db_client, "/auth/password/login", {
        "identifier": "direct@example.com", "password": _PW, "verify_nonce": "nonce-direct"})
    flow, flow_token = _refused_and_link(db_client, "/auth/authorize/password", {
        "oauth_state": _oauth_state(db_client), "identifier": "authorize@example.com",
        "password": _PW, "verify_nonce": "nonce-authorize"})

    assert direct.status_code == flow.status_code == 403
    assert direct.json() == flow.json()
    assert flow.json()["error"] == "email_unverified"

    for token, nonce in ((direct_token, "nonce-direct"), (flow_token, "nonce-authorize")):
        r = db_client.post("/auth/email/verify-confirm", json={"token": token, "verify_nonce": nonce})
        assert r.status_code == 200, r.text
        assert r.json().get("access_token"), "the link signs in the browser that holds its nonce"


def test_a_wrong_password_is_refused_alike_by_both_routes(db_client, local_only):
    _make_person(email="pw@example.com", email_verified=True, password=_PW)
    direct = db_client.post("/auth/password/login", json={"identifier": "pw@example.com", "password": "wrong"})
    flow = db_client.post("/auth/authorize/password", json={
        "oauth_state": _oauth_state(db_client), "identifier": "pw@example.com", "password": "wrong"})
    assert direct.status_code == flow.status_code == 401
    assert direct.json() == flow.json()
