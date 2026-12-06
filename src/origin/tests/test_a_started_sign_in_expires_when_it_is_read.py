"""A started sign-in expires when it is read, not only when a sweep happens to run.

A started sign-in (`pkce_challenges`) lives `_AUTH_CACHE_TTL`. Every read of one goes through
`auth_router._started_sign_in`, which checks its age with the one check minted codes use
(`_expired`), so on a quiet node, where no `/authorize` runs the sweep, an 11-minute-old state
takes no password, no mailed code and no callback.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from .test_a_sign_in_code_drops_a_password_nobody_proved import (  # noqa: F401 (fixtures)
    _PW, _person, db_client)

EMAIL = "quiet@example.test"


def _started(age: timedelta) -> str:
    import origin.routers.auth_router as ar

    state = "state-%d" % int(age.total_seconds())
    ar.pkce_challenges[state] = {
        "provider": ar._LOCAL_PROVIDER, "client_id": "platform",
        "redirect_uri": "http://localhost/callback", "state": "s", "scope": "openid",
        "code_challenge": "c" * 43, "code_challenge_method": "S256", "expected_iss": None,
        "timestamp": datetime.now(timezone.utc) - age}
    return state


@pytest.fixture
def quiet(db_client, monkeypatch):
    """No sweep runs: whatever refuses the old state is the read itself."""
    import origin.routers.auth_router as ar

    monkeypatch.setattr(ar, "_prune_auth_cache", lambda now: None)
    _person(EMAIL, verified=True)
    return db_client


def _password(client, state):
    return client.post("/auth/authorize/password",
                       json={"oauth_state": state, "identifier": EMAIL, "password": _PW})


def test_an_eleven_minute_old_sign_in_takes_no_password(quiet):
    import origin.routers.auth_router as ar

    state = _started(timedelta(minutes=11))
    r = _password(quiet, state)
    assert r.status_code == 400, r.text
    assert state not in ar.pkce_challenges, "the expired sign-in is dropped as it is read"


def test_an_eleven_minute_old_sign_in_takes_no_mailed_code(quiet):
    r = quiet.post("/auth/authorize/otp/request",
                   json={"oauth_state": _started(timedelta(minutes=11)), "email": EMAIL})
    assert r.status_code == 400, r.text


def test_an_eleven_minute_old_sign_in_takes_no_callback(quiet):
    r = quiet.get("/auth/callback", params={"state": _started(timedelta(minutes=11)), "code": "x"},
                  follow_redirects=False)
    assert r.status_code == 400, r.text


def test_a_nine_minute_old_sign_in_still_takes_the_password(quiet):
    r = _password(quiet, _started(timedelta(minutes=9)))
    assert r.status_code == 200, r.text
