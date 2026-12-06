"""A person who already has an account and signs in through a provider for the first time keeps
their id, their grants and keys with it, once they prove the account by one step-up.

The provider callback, for an identity Origin does not know and a verified address an account
already has, sends the person to the link claim instead of completing the sign-in. A code mailed
to the account's address (or one of its passkeys) links the identity and completes the sign-in
as that account. A wrong code links nothing; five end the claim. A new address gets a new person,
and an address the provider did not verify is not offered a claim.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest
from jose import jwt

from origin.tests.test_authorize_local_methods import _make_person, _pkce, db_client  # noqa: F401

REDIRECT = "http://localhost:8080/cb"


@pytest.fixture
def provider(monkeypatch):
    """A registered provider whose callback returns the user info a test sets, mail configured,
    and every mailed code captured."""
    from origin.routers import auth_router
    from origin.services import email_service, link_claims, otp_service
    from origin.services.oidc_providers import REGISTERED_PROVIDERS

    saved = dict(REGISTERED_PROVIDERS)
    REGISTERED_PROVIDERS.clear()
    REGISTERED_PROVIDERS["idp"] = {"label": "Upstream", "type": "oidc",
                                   "redirect_uri": "http://localhost:8080/auth/callback",
                                   "issuer": None}
    monkeypatch.setattr(email_service, "is_configured", lambda: True)
    mailed: list = []

    async def deliver(email, code, context=""):
        mailed.append((email, code))
        return True
    monkeypatch.setattr(otp_service, "deliver_otp", deliver)

    state = {"userinfo": None}

    class Client:
        async def authorize_access_token(self, request):
            return {"userinfo": state["userinfo"]}
    monkeypatch.setattr(auth_router.oauth, "create_client", lambda name: Client())
    link_claims.clear()
    yield state, mailed
    link_claims.clear()
    REGISTERED_PROVIDERS.clear()
    REGISTERED_PROVIDERS.update(saved)


def _callback(client, state, *, sub, email, verified=True):
    from origin.routers import auth_router
    from datetime import datetime, timezone

    _, challenge = _pkce()
    oauth_state = "os-" + sub
    auth_router.pkce_challenges[oauth_state] = {
        "client_id": "agience-client", "redirect_uri": REDIRECT, "provider": "idp",
        "scope": "openid email profile", "state": "st", "code_challenge": challenge,
        "code_challenge_method": "S256", "expected_iss": None,
        "timestamp": datetime.now(timezone.utc), "prompt": None, "max_age": None,
    }
    state["userinfo"] = {"sub": sub, "email": email, "email_verified": verified, "name": "P"}
    return client.get("/auth/callback", params={"state": oauth_state}, follow_redirects=False)


def _token(client, location):
    verifier, _ = _pkce()
    q = parse_qs(urlparse(location).query)
    assert q.get("state") == ["st"]
    r = client.post("/auth/token", data={"grant_type": "authorization_code", "code": q["code"][0],
                                         "redirect_uri": REDIRECT, "client_id": "agience-client",
                                         "code_verifier": verifier})
    return r


def _claim_id(r):
    assert r.status_code == 302, r.text
    loc = urlparse(r.headers["location"])
    assert loc.path == "/auth/link-claim", r.headers["location"]
    return parse_qs(loc.query)["claim"][0]


def _linked(sub):
    from origin.db.session import SessionLocal
    from origin.services import person_service

    with SessionLocal() as db:
        p = person_service.get_user_by_oidc_identity(db, "idp", sub)
        return str(p.id) if p else None


def test_the_existing_person_keeps_their_id_after_a_mailed_code(db_client, provider):
    state, mailed = provider
    pid = _make_person(email="old@example.com", email_verified=True, password="pw-long-enough-1")
    cid = _claim_id(_callback(db_client, state, sub="s-1", email="old@example.com"))

    d = db_client.get(f"/auth/link-claim/{cid}").json()
    assert d == {"provider": "Upstream", "email": "o***@example.com", "passkey": False, "code": True}
    assert db_client.post(f"/auth/link-claim/{cid}/code").json()["sent"] is True
    assert mailed and mailed[-1][0] == "old@example.com"

    r = db_client.post(f"/auth/link-claim/{cid}/verify", json={"code": mailed[-1][1]})
    assert r.status_code == 200, r.text
    assert _linked("s-1") == pid
    tok = _token(db_client, r.json()["redirect"])
    assert tok.status_code == 200, tok.text
    assert jwt.get_unverified_claims(tok.json()["access_token"])["sub"] == pid

    # The next sign-in through the provider is known: no claim, the same person.
    r = _callback(db_client, state, sub="s-1", email="old@example.com")
    assert urlparse(r.headers["location"]).path == "/cb"
    assert jwt.get_unverified_claims(_token(db_client, r.headers["location"]).json()["access_token"])["sub"] == pid


def test_without_the_step_up_nothing_is_linked(db_client, provider):
    state, mailed = provider
    _make_person(email="held@example.com", email_verified=True, password="pw-long-enough-1")
    cid = _claim_id(_callback(db_client, state, sub="s-2", email="held@example.com"))
    db_client.post(f"/auth/link-claim/{cid}/code")
    r = db_client.post(f"/auth/link-claim/{cid}/verify", json={"code": "000000"
                       if mailed[-1][1] != "000000" else "111111"})
    assert r.status_code == 401
    assert _linked("s-2") is None
    assert db_client.post(f"/auth/link-claim/{cid}/passkey-options").status_code == 400
    assert db_client.post(f"/auth/link-claim/{cid}/passkey",
                          json={"credential": {"id": "x"}, "challenge": "nope"}).status_code == 401
    assert _linked("s-2") is None


def test_five_failed_proofs_end_the_claim(db_client, provider):
    state, _ = provider
    _make_person(email="five@example.com", email_verified=True, password="pw-long-enough-1")
    cid = _claim_id(_callback(db_client, state, sub="s-3", email="five@example.com"))
    for _ in range(5):
        db_client.post(f"/auth/link-claim/{cid}/verify", json={"code": "999999"})
    assert db_client.get(f"/auth/link-claim/{cid}").status_code == 404


def test_a_claim_is_spent_by_its_first_success(db_client, provider):
    state, mailed = provider
    _make_person(email="once@example.com", email_verified=True, password="pw-long-enough-1")
    cid = _claim_id(_callback(db_client, state, sub="s-4", email="once@example.com"))
    db_client.post(f"/auth/link-claim/{cid}/code")
    assert db_client.post(f"/auth/link-claim/{cid}/verify", json={"code": mailed[-1][1]}).status_code == 200
    assert db_client.get(f"/auth/link-claim/{cid}").status_code == 404


def test_a_new_person_gets_a_new_id(db_client, provider):
    state, _ = provider
    existing = _make_person(email="someone@example.com", email_verified=True)
    r = _callback(db_client, state, sub="s-5", email="new@example.com")
    assert urlparse(r.headers["location"]).path == "/cb"
    sub = jwt.get_unverified_claims(_token(db_client, r.headers["location"]).json()["access_token"])["sub"]
    assert sub != existing and _linked("s-5") == sub


def test_an_unverified_provider_address_gets_no_claim(db_client, provider):
    """Joined by nothing: the exchange still refuses the identity, as before."""
    state, _ = provider
    _make_person(email="unv@example.com", email_verified=True)
    r = _callback(db_client, state, sub="s-6", email="unv@example.com", verified=False)
    assert urlparse(r.headers["location"]).path == "/cb"
    assert _token(db_client, r.headers["location"]).status_code == 409
    assert _linked("s-6") is None


def test_an_unknown_claim_is_not_found(db_client, provider):
    assert db_client.get("/auth/link-claim/nope").status_code == 404
    assert db_client.post("/auth/link-claim/nope/code").status_code == 404


# -- the link as a co-signed ledger entry ------------------------------------------------------------

def _link_entries():
    import json

    from origin.db.session import SessionLocal
    from origin.models.authority_ledger import AuthorityEntry

    with SessionLocal() as db:
        return [(json.loads(r.body), r.actor, r.credential_kind)
                for r in db.query(AuthorityEntry).filter(AuthorityEntry.kind == "link")
                .order_by(AuthorityEntry.seq)]


def test_the_link_is_a_co_signed_ledger_entry(db_client, provider):
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger as ledger

    state, mailed = provider
    pid = _make_person(email="ledger@example.com", email_verified=True, password="pw-long-enough-1")
    cid = _claim_id(_callback(db_client, state, sub="s-7", email="ledger@example.com"))
    assert _link_entries() == []
    db_client.post(f"/auth/link-claim/{cid}/code")
    assert db_client.post(f"/auth/link-claim/{cid}/verify", json={"code": mailed[-1][1]}).status_code == 200
    assert _link_entries() == [({"kind": "link", "principal_id": pid, "provider": "idp",
                                 "subject": "s-7", "state": "linked"}, pid, ledger.LINK_CLAIM)]
    with SessionLocal() as db:
        ok, why = ledger.verify_chain(db)
    assert ok, why


def _append(db, body, kind, actor, proof):
    from origin.services import authority_ledger as ledger

    return ledger.append(db, body, actor=ledger.Actor(actor, kind, "t-" + kind), proof=proof)


@pytest.mark.parametrize("kind,actor_is_principal,proof,why", [
    ("access", True, {"step_up": "code"}, "never on a credential"),
    ("operator", True, {"step_up": "code"}, "never on a credential"),
    ("link_claim", False, {"step_up": "code"}, "names the person who proved"),
    ("link_claim", True, None, "needs the person's step-up"),
    ("link_claim", True, {"step_up": "password"}, "needs the person's step-up"),
])
def test_a_link_is_refused_without_the_step_up_or_on_any_other_credential(
        db_client, kind, actor_is_principal, proof, why):
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger as ledger

    pid = _make_person(email=f"r-{kind}-{actor_is_principal}-{bool(proof)}@example.com",
                       email_verified=True)
    body = {"kind": "link", "principal_id": pid, "provider": "idp", "subject": "r-" + pid,
            "state": "linked"}
    with SessionLocal() as db:
        with pytest.raises(ledger.EntryRefused) as e:
            _append(db, body, kind, pid if actor_is_principal else "someone-else", proof)
        assert why in str(e.value)
    assert _link_entries() == []


def test_one_provider_identity_links_one_person_and_a_repeat_changes_nothing(db_client):
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger as ledger

    a = _make_person(email="a-link@example.com", email_verified=True)
    b = _make_person(email="b-link@example.com", email_verified=True)
    body = {"kind": "link", "principal_id": a, "provider": "idp", "subject": "dup", "state": "linked"}
    with SessionLocal() as db:
        assert _append(db, body, "link_claim", a, {"step_up": "passkey"})["outcome"] == "appended"
        assert _append(db, body, "link_claim", a, {"step_up": "passkey"})["outcome"] == "unchanged"
        with pytest.raises(ledger.EntryRefused) as e:
            _append(db, {**body, "principal_id": b}, "link_claim", b, {"step_up": "code"})
        assert e.value.status == 409
        with pytest.raises(ledger.EntryRefused):
            _append(db, {"kind": "grant", "grant_id": "g", "grantee_id": a, "grantee_type": "user",
                         "resource_id": "r", "actions": ["read"], "effect": "allow",
                         "state": "active", "expires_at": None, "target": None,
                         "max_claims": None}, "link_claim", a, {"step_up": "code"})
        ok, why = ledger.verify_chain(db)
    assert ok, why
