"""An invite on an item only Mantle's core holds is mailed, shown and claimed through Origin.

Origin's replica never learns such an item, so the invite is no ledger entry. When its maker asks
Origin to mail it, Origin keeps it as a core invite (`services.core_invites`): the invite page, the
Inbox, accept, decline and claim answer from that record, and a claim is handed to Mantle's claim
verb with the claimant's principal and their verified address's digest, under a JWT Origin signs.
"""
from __future__ import annotations

import hashlib

from jose import jwt as jose_jwt
import pytest

from origin.services import core_invites
from origin.services.authority_ledger import target_digest
from origin.tests import authority_fixtures as af
from origin.tests import test_an_invite_made_at_mantle_is_mailed_here as _m

custody_client = _m.custody_client
world = _m.world
mailed = _m.mailed
_hdr = _m._hdr
_session = _m._session

TOKEN = "core-claim-token"
DAN = "dan@team.test"
ITEM = "core-workspace-1"


@pytest.fixture
def mantle(monkeypatch):
    """Mantle's claim verb, as Origin calls it: each call is kept, and it answers with a grant."""
    from origin import config
    calls = []
    answer = {"status": 201, "body": {"id": "g-core-1", "resource_id": ITEM, "grantee_id": "x"}}

    def post(url, bearer, body):
        calls.append({"url": url, "bearer": bearer, "body": body})
        return answer["status"], answer["body"]

    monkeypatch.setattr(config, "MANTLE_URI", "http://mantle.test")
    monkeypatch.setattr(core_invites, "post_claim", post)
    return {"calls": calls, "answer": answer}


def _ledger_and_replica_hold_nothing_of(item):
    from origin.db.session import SessionLocal
    from origin.models.authority_ledger import AuthorityGrant
    with SessionLocal() as db:
        assert db.query(AuthorityGrant).filter(AuthorityGrant.resource_id == item).count() == 0


def _mail(c, world, invite_id="ci-1", email=DAN, token=TOKEN):
    _session(c, world["alice"][0])
    return c.post(f"/auth/me/authority/invites/{invite_id}/mail",
                  json={"email": email, "token": token, "resource_id": ITEM,
                        "resource_name": "Core plans"}, headers=_hdr())


def test_an_invite_held_only_as_a_core_invite_is_mailed_shown_and_claimed(
        custody_client, world, mailed, mantle):
    c = custody_client
    r = _mail(c, world)
    assert r.status_code == 200, r.text
    assert r.json()["resource_id"] == ITEM
    (sent,) = mailed
    assert sent["to"] == DAN and sent["url"].endswith("/invite/" + TOKEN)
    assert sent["item"] == "Core plans"
    _ledger_and_replica_hold_nothing_of(ITEM)

    dan, _ = af.person("Dan", email=DAN)
    _session(c, dan)
    r = c.post("/auth/me/authority/invite-context", json={"token": TOKEN}, headers=_hdr())
    assert r.status_code == 200, r.text
    ctx = r.json()
    assert ctx["invite_id"] == "ci-1" and ctx["resource_id"] == ITEM
    assert ctx["state"] == "active" and ctx["for_you"] is True

    r = c.get("/auth/me/authority/invites/incoming", headers=_hdr())
    assert [i["invite_id"] for i in r.json()["invites"]] == ["ci-1"]
    assert r.json()["invites"][0]["from"]

    r = c.post("/auth/me/authority/claim", json={"token": TOKEN}, headers=_hdr())
    assert r.status_code == 200, r.text
    assert r.json() == {"resource_id": ITEM, "grant_id": "g-core-1"}
    (call,) = mantle["calls"]
    digest = target_digest("email", DAN)
    invite_hash = hashlib.sha256(TOKEN.encode()).hexdigest()
    assert call["url"] == "http://mantle.test" + core_invites.CLAIM_PATH
    assert call["body"] == {"invite_hash": invite_hash, "principal_id": dan,
                            "address_digest": digest, "token": TOKEN}
    claims = jose_jwt.get_unverified_claims(call["bearer"])
    assert claims["principal_type"] == "service" and claims["aud"] == "mantle"
    assert claims["iss"] == claims["sub"] != dan
    assert claims["exp"] - claims["iat"] <= core_invites.CLAIM_TTL_SECONDS
    _ledger_and_replica_hold_nothing_of(ITEM)

    r = c.post("/auth/me/authority/invite-context", json={"token": TOKEN}, headers=_hdr())
    assert r.json()["state"] == "accepted"
    assert c.get("/auth/me/authority/invites/incoming", headers=_hdr()).json()["invites"] == []


def test_accept_in_the_app_claims_without_the_token(custody_client, world, mailed, mantle):
    c = custody_client
    assert _mail(c, world).status_code == 200
    dan, _ = af.person("Dan", email=DAN)
    _session(c, dan)
    r = c.post("/auth/me/authority/invites/ci-1/accept", json={}, headers=_hdr())
    assert r.status_code == 200, r.text
    (call,) = mantle["calls"]
    assert "token" not in call["body"] and call["body"]["principal_id"] == dan


def test_only_the_person_it_names_claims_it(custody_client, world, mailed, mantle):
    c = custody_client
    assert _mail(c, world).status_code == 200
    _session(c, world["carol"][0])
    r = c.post("/auth/me/authority/claim", json={"token": TOKEN}, headers=_hdr())
    assert r.status_code == 403
    r = c.post("/auth/me/authority/invites/ci-1/accept", json={}, headers=_hdr())
    assert r.status_code == 403
    unverified, _ = af.person("Dan2", email=DAN, verified=False)
    _session(c, unverified)
    r = c.post("/auth/me/authority/claim", json={"token": TOKEN}, headers=_hdr())
    assert r.status_code == 403 and "verify" in r.text
    assert mantle["calls"] == []


@pytest.mark.parametrize("status", [404, 403, 410])
def test_a_claim_mantle_refuses_is_refused_and_stays_pending(
        custody_client, world, mailed, mantle, status):
    c = custody_client
    assert _mail(c, world).status_code == 200
    mantle["answer"].update(status=status, body={"detail": "no"})
    dan, _ = af.person("Dan", email=DAN)
    _session(c, dan)
    r = c.post("/auth/me/authority/claim", json={"token": TOKEN}, headers=_hdr())
    assert r.status_code == status
    r = c.post("/auth/me/authority/invite-context", json={"token": TOKEN}, headers=_hdr())
    assert r.json()["state"] == "active"


def test_a_declined_core_invite_is_not_claimed(custody_client, world, mailed, mantle):
    c = custody_client
    assert _mail(c, world).status_code == 200
    dan, _ = af.person("Dan", email=DAN)
    _session(c, dan)
    r = c.post("/auth/me/authority/invites/ci-1/decline", json={}, headers=_hdr())
    assert r.status_code == 200, r.text
    r = c.post("/auth/me/authority/claim", json={"token": TOKEN}, headers=_hdr())
    assert r.status_code == 410
    assert mantle["calls"] == []


@pytest.mark.parametrize("case", ["another person", "another token", "another address"])
def test_a_core_invite_is_mailed_again_only_by_its_maker_with_its_token_to_its_address(
        custody_client, world, mailed, mantle, case):
    c = custody_client
    assert _mail(c, world).status_code == 200
    mailed.clear()
    if case == "another person":
        _session(c, world["bob"][0])
        r = c.post("/auth/me/authority/invites/ci-1/mail",
                   json={"email": DAN, "token": TOKEN, "resource_id": ITEM}, headers=_hdr())
    elif case == "another token":
        r = _mail(c, world, token="not-the-token")
    else:
        r = _mail(c, world, email="mallory@team.test")
    assert r.status_code == 403, r.text
    assert mailed == []


def test_a_token_already_kept_for_another_invite_is_refused(custody_client, world, mailed):
    c = custody_client
    assert _mail(c, world).status_code == 200
    assert _mail(c, world, invite_id="ci-2").status_code == 403


def test_the_invite_page_names_what_a_core_invite_grants_as_its_maker_sent_it(
        custody_client, world, mailed):
    """The page names the role an invite grants. A core invite's actions come with its
    mail and are kept with it; the page gets them, and the item's name, from invite-context."""
    c = custody_client
    _session(c, world["alice"][0])
    r = c.post("/auth/me/authority/invites/ci-2/mail",
               json={"email": DAN, "token": TOKEN, "resource_id": ITEM, "resource_name": "Core plans",
                     "actions": ["read"]}, headers=_hdr())
    assert r.status_code == 200, r.text
    dan, _ = af.person("Dan", email=DAN)
    _session(c, dan)
    ctx = c.post("/auth/me/authority/invite-context", json={"token": TOKEN}, headers=_hdr()).json()
    assert ctx["actions"] == ["read"] and ctx["resource_name"] == "Core plans"


def test_a_core_invite_mailed_without_actions_names_none_and_unknown_ones_are_refused(
        custody_client, world, mailed):
    c = custody_client
    r = _mail(c, world)
    assert r.status_code == 200, r.text
    dan, _ = af.person("Dan", email=DAN)
    _session(c, dan)
    assert c.post("/auth/me/authority/invite-context", json={"token": TOKEN},
                  headers=_hdr()).json()["actions"] == []
    _session(c, world["alice"][0])
    r = c.post("/auth/me/authority/invites/ci-3/mail",
               json={"email": DAN, "token": "another-token", "resource_id": ITEM,
                     "actions": ["read", "own"]}, headers=_hdr())
    assert r.status_code == 403 and "actions names only" in r.text


def test_kept_actions_keeps_known_names_in_one_order():
    assert core_invites.kept_actions(["update", "read", "read"]) == "read,update"
    assert core_invites.kept_actions([]) is None and core_invites.kept_actions(None) is None
    with pytest.raises(ValueError):
        core_invites.kept_actions("read")


def _names(c, ids):
    return c.post("/auth/me/authority/invites/claimed/names", json={"ids": ids}, headers=_hdr())


def test_the_inviter_learns_the_name_of_whoever_claimed_their_invite(custody_client, world, mailed, mantle):
    # The share dialog names a member who joined by an invite; Mantle holds no name for them.
    c = custody_client
    assert _mail(c, world).status_code == 200
    dan, _ = af.person("Dan", email=DAN)
    _session(c, dan)
    assert _names(c, [dan]).json() == {"names": {}}          # not claimed yet
    assert c.post("/auth/me/authority/invites/ci-1/accept", json={}, headers=_hdr()).status_code == 200
    carol = world["carol"][0]
    _session(c, world["alice"][0])
    r = _names(c, [dan, carol, "nobody"])
    assert r.status_code == 200, r.text
    assert r.json() == {"names": {dan: "Dan"}}               # carol accepted nothing from alice
    _session(c, carol)
    assert _names(c, [dan]).json() == {"names": {}}          # dan accepted nothing from carol


def test_names_asks_after_a_list_of_ids_only(custody_client, world):
    c = custody_client
    _session(c, world["alice"][0])
    assert _names(c, "dan").status_code == 400
    assert _names(c, ["x"] * 201).status_code == 400
