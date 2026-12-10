"""Signing in again after signing out gets the web app its token for Mantle in the new session.

Signing out revokes the Origin session the browser carried (`GET /logout`). A new sign-in on
Origin's own page starts a new session and sets its cookie in place of the old one, so the web
app's next `POST /auth/me/authority/mantle-token` answers 200. The revoked session stays refused:
any copy of its cookie, kept by this browser or by another, still mints nothing.
"""
from __future__ import annotations

from origin.tests.test_a_sign_in_on_origin_s_page_starts_the_session import (
    APP_PAGE, ORIGIN_PAGE, _login, _mantle_token, _register, c, custody_client)  # noqa: F401


def _cookie(c):
    from origin.services import origin_session
    return c.cookies.get(origin_session.cookie_name())


def test_sign_out_then_sign_in_again_mints_a_token_for_mantle(c):
    assert _register(c, "dana", APP_PAGE).status_code == 200
    c.cookies.clear()
    assert _login(c, "dana", ORIGIN_PAGE).status_code == 200
    first = _cookie(c)
    assert first and _mantle_token(c).status_code == 200

    assert c.get("/logout").status_code == 200
    assert _mantle_token(c).status_code == 401

    r = _login(c, "dana", ORIGIN_PAGE)
    assert r.status_code == 200, r.text
    second = _cookie(c)
    assert second and second != first
    t = _mantle_token(c)
    assert t.status_code == 200, t.text
    assert t.json()["access_token"]

    from origin.services import origin_session
    c.cookies.clear()
    c.cookies.set(origin_session.cookie_name(), first)
    assert _mantle_token(c).status_code == 401
