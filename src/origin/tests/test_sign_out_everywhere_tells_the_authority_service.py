"""Sign-out everywhere sends the authority service Origin's signed sign-out notice (B-5131).

The service admits a person's credential until it expires unless it hears that they signed out.
With an authority service configured, a person's sign-out everywhere posts one notice for them to
`POST /internal/authority/signed-out`, signed by Origin as issuer with `token_type` "signout" and
the authority as audience; with none configured, nothing is made or sent. A notice the service does
not take (down, a timeout, a refusal) is kept and sent again until it is taken, or until it expires.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from jose import jwt as jose_jwt

from origin.tests import test_the_eighth_review_s_sign_in_cases as base

custody_client = base.custody_client

SERVICE = "http://authority.test"


def _sign_out_everywhere(c, person_id):
    from origin import config
    from origin.services.auth_service import create_jwt_token
    access = create_jwt_token({"sub": person_id, "email": "r@x.test", "name": "R",
                               "client_id": "platform", "aud": config.AUTHORITY_ISSUER})
    r = c.post("/auth/sign-out-everywhere", headers={"Authorization": f"Bearer {access}"})
    assert r.status_code == 200, r.text


def _kept():
    from origin.db.session import SessionLocal
    from origin.models.authority_ledger import SignoutNotice
    with SessionLocal() as db:
        return [row.jti for row in db.query(SignoutNotice).all()]


def _service(monkeypatch, answers):
    """The authority service, answering each post with the next of answers (None: no answer)."""
    from origin import config
    from origin.services import signout_notice
    monkeypatch.setattr(config, "AUTHORITY_SERVICE_URI", SERVICE)
    posts = []

    def post(url, token):
        posts.append((url, token))
        return answers.pop(0) if answers else 200
    monkeypatch.setattr(signout_notice, "post", post)
    return posts


def test_sign_out_everywhere_posts_one_signed_notice_for_the_person(custody_client, monkeypatch):
    from origin import config
    from prism.trust import grant_proof
    c = custody_client
    posts = _service(monkeypatch, [200])
    person, _rt = base._signed_in(c)
    _sign_out_everywhere(c, person)
    assert len(posts) == 1
    url, token = posts[0]
    assert url == SERVICE + "/internal/authority/signed-out"
    jwks = c.get("/.well-known/jwks.json").json()
    claims = jose_jwt.decode(token, jwks, algorithms=["RS256", "ES256"], audience=grant_proof.AUDIENCE,
                             issuer=config.AUTHORITY_ISSUER)
    assert claims["sub"] == person and claims["token_type"] == "signout"
    assert claims["jti"] and claims["iat"] <= claims["exp"]
    assert _kept() == []


def test_with_no_authority_service_nothing_is_made_or_sent(custody_client, monkeypatch):
    from origin import config
    from origin.services import signout_notice
    c = custody_client
    monkeypatch.setattr(config, "AUTHORITY_SERVICE_URI", "")
    posts = []
    monkeypatch.setattr(signout_notice, "post", lambda url, token: posts.append(url) or 200)
    person, _rt = base._signed_in(c)
    _sign_out_everywhere(c, person)
    assert posts == [] and _kept() == []


def test_a_notice_the_service_does_not_take_is_kept_and_sent_again(custody_client, monkeypatch):
    from origin.db.session import SessionLocal
    from origin.services import signout_notice
    c = custody_client
    posts = _service(monkeypatch, [None, 503, 409])        # down, refusing, then already has it
    person, _rt = base._signed_in(c)
    _sign_out_everywhere(c, person)
    assert len(posts) == 1 and len(_kept()) == 1
    with SessionLocal() as db:
        assert signout_notice.send_pending(db) == 0
    assert len(posts) == 2 and len(_kept()) == 1
    with SessionLocal() as db:
        assert signout_notice.send_pending(db) == 1
    assert len(posts) == 3 and _kept() == []
    assert posts[0][1] == posts[1][1] == posts[2][1]         # the same notice each time


def test_an_expired_notice_is_dropped_unsent(custody_client, monkeypatch):
    from origin.db.session import SessionLocal
    from origin.models.authority_ledger import SignoutNotice
    from origin.services import signout_notice
    custody_client  # noqa: B018 - the app and its store
    posts = _service(monkeypatch, [])
    with SessionLocal() as db:
        db.add(SignoutNotice(jti="old", token="t",
                             expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
        db.commit()
        assert signout_notice.send_pending(db) == 0
    assert posts == [] and _kept() == []
