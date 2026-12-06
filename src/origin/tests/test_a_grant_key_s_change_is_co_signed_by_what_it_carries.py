"""Mantle submits an agent's change to reach on the grant key it acts on, and Origin co-signs it by
what the key carries.

The acting credential is the key itself. Origin finds it by the token's SHA-256 against the key
entry it holds; the key's id is the actor (kind `grant_key`) and its members are what it reaches,
each no wider than what the person who minted it holds there now, under that person's denies. A
key Origin did not mint is not a credential it recognises (401), and one revoked changes nothing
(403).
"""
from __future__ import annotations

from origin.models.authority_ledger import AuthorityEntry
from origin.tests import authority_fixtures as af
from origin.tests.test_background_work_runs_on_a_job_grant import ALL as _ROOT_ALL
from origin.tests.test_a_key_is_minted_at_origin_s_page import (
    PATH, _mint, _people, _post, custody_client)  # noqa: F401  (fixture)


def _key(c, who, actions):
    r = _mint(c, who, members=[{"resource_id": who[0], "actions": actions}])
    assert r.status_code == 201, r.text
    return r.json()["grant_id"], r.json()["token"]


def _add(c, token, src, dst):
    return af.submit(c, token, af.edge(src, dst), batch=None, via_session=False)


def test_a_key_s_creation_is_co_signed_with_the_key_as_actor(custody_client):
    from origin.db.session import SessionLocal
    c = custody_client
    alice, _ = _people(c)
    kid, token = _key(c, alice, ["read", "create"])
    r = _add(c, token, alice[0], "made-by-agent")
    assert r.status_code == 200, r.text
    with SessionLocal() as db:
        row = db.query(AuthorityEntry).filter(AuthorityEntry.seq == r.json()["seq"]).one()
        assert (row.actor, row.credential_kind) == (kid, "grant_key")


def test_a_key_changes_nothing_its_members_do_not_reach(custody_client):
    c = custody_client
    alice, bob = _people(c)
    _, token = _key(c, alice, ["read"])
    assert _add(c, token, alice[0], "not-made").status_code == 403
    assert _add(c, token, bob[0], "not-made-either").status_code == 403


def test_a_key_origin_did_not_mint_is_refused(custody_client):
    c = custody_client
    alice, _ = _people(c)
    r = _add(c, "agk_never-minted-here", alice[0], "x-1")
    assert r.status_code == 401 and "did not mint" in r.text


def test_a_revoked_key_is_refused(custody_client):
    c = custody_client
    alice, _ = _people(c)
    kid, token = _key(c, alice, ["read", "create"])
    assert _post(c, alice, f"{PATH}/{kid}/revoke").status_code == 200
    r = _add(c, token, alice[0], "x-2")
    assert r.status_code == 403 and "revoked" in r.text


# -- a key holds no more than its issuer holds now (Mantle's `_as_held_now`) ----------------------

def _in_session(c, who, entry):
    return af.ok(af.session_submit(c, who[0], entry, None))


def test_a_right_its_issuer_has_lost_is_not_co_signed_for_the_key(custody_client):
    c = custody_client
    alice, _ = _people(c)
    _, token = _key(c, alice, ["read", "create"])
    _in_session(c, alice, af.grant(f"g-{alice[0]}", alice[0], alice[0],
                                   [a for a in _ROOT_ALL if a != "create"]))
    r = _add(c, token, alice[0], "after-the-loss")
    assert r.status_code == 403, r.text


def test_an_issuer_s_deny_is_the_key_s_on_the_resource_and_below_it(custody_client):
    c = custody_client
    alice, _ = _people(c)
    child = "child-of-" + alice[0][:8]
    af.ok(af.submit(c, alice[1], af.edge(alice[0], child), batch="mk"))
    af.ok(af.submit(c, alice[1], af.grant("g-" + child, alice[0], child, _ROOT_ALL), batch="mk"))
    _, token = _key(c, alice, ["read", "create"])
    _in_session(c, alice, af.grant("d-child", alice[0], child, ["create"], effect="deny"))
    assert _add(c, token, child, "under-the-deny").status_code == 403
    assert _add(c, token, alice[0], "beside-the-deny").status_code == 200
    _in_session(c, alice, af.grant("d-top", alice[0], alice[0], ["create"], effect="deny"))
    assert _add(c, token, alice[0], "under-the-top-deny").status_code == 403
