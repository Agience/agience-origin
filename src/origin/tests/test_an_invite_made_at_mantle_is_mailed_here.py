"""An invite made at Mantle is mailed here, and its address never reaches Mantle.

The sharing dialog makes an invite at Mantle on the person's proof (review 19). Before it does,
`POST /auth/me/authority/invite-target` gives the digest of the invitee's canonical address,
refused as `/invites` would refuse the invite; Mantle carries only that digest. Once Mantle has
made the invite and Origin co-signed it, `POST /auth/me/authority/invites/{id}/mail` mails it: only
for the person who made it, with the invite's own claim token, to the address its target names.
"""
from __future__ import annotations

import hashlib

import pytest

from origin.services import email_service as E
from origin.services.authority_ledger import target_digest
from origin.tests import authority_fixtures as af
from origin.tests import operator_console_fixtures as oc
from origin.tests import test_a_grant_change_through_mantle_stands_on_the_person_s_proof as _pm
from origin.tests import test_origin_co_signs_only_changes_the_actor_may_make as _co

custody_client = _co.custody_client
world = _co.world

TOKEN = "claim-token-from-mantle"
DAN = "dan@team.test"


def _hdr():
    from origin import config
    return {"Origin": config.APP_URI or config.ORIGIN_URI, "X-Origin-Session": "1"}


@pytest.fixture
def mailed(monkeypatch):
    out = []

    async def send_invite(to_email, from_name, resource_name, claim_url, *, from_email):
        out.append({"to": to_email, "url": claim_url, "item": resource_name, "from": from_email})
        return True

    monkeypatch.setattr(E, "is_configured", lambda: True)
    monkeypatch.setattr(E, "send_invite", send_invite)
    return out


def _made_at_mantle(c, world, gid="i-m1", target=DAN):
    """An invite Mantle made on alice's proof and the co-signer took, as Mantle sends it."""
    alice, credential = world["alice"]
    entry = af.invite(gid, TOKEN, "W", target=("email", target), max_claims=1)
    af.ok(_pm._through_mantle(c, credential, entry, _pm._proof(alice, entry)))
    return entry


def _session(c, who):
    c.cookies.clear()
    oc.origin_page_session(c, who)


def test_the_target_is_the_canonical_address_s_digest(custody_client, world, mailed):
    _session(custody_client, world["alice"][0])
    r = custody_client.post("/auth/me/authority/invite-target", json={"email": " Dan@Team.test. "},
                            headers=_hdr())
    assert r.status_code == 200, r.text
    assert r.json() == {"kind": "email", "digest": target_digest("email", DAN), "email": DAN}


def test_an_unverified_sender_gets_no_target(custody_client, mailed):
    pid, _ = af.person("Eve", email="eve@team.test", verified=False)
    _session(custody_client, pid)
    r = custody_client.post("/auth/me/authority/invite-target", json={"email": DAN}, headers=_hdr())
    assert r.status_code == 403


def test_the_maker_mails_their_invite_with_its_own_token(custody_client, world, mailed):
    _made_at_mantle(custody_client, world)
    _session(custody_client, world["alice"][0])
    r = custody_client.post("/auth/me/authority/invites/i-m1/mail",
                            json={"email": DAN, "token": TOKEN, "resource_name": "Plans"},
                            headers=_hdr())
    assert r.status_code == 200, r.text
    assert r.json()["email"] == DAN and r.json()["resource_id"] == "W"
    (sent,) = mailed
    assert sent["to"] == DAN and sent["url"].endswith("/invite/" + TOKEN)
    assert sent["item"] == "Plans" and sent["from"] == "alice@team.test"
    from origin.db.session import SessionLocal
    from origin.models.authority_ledger import InviteAddress
    with SessionLocal() as db:
        assert db.get(InviteAddress, "i-m1").email == DAN


@pytest.mark.parametrize("case", ["another person", "another token", "another address", "revoked"])
def test_an_invite_is_mailed_only_by_its_maker_with_its_token_to_its_address(
        custody_client, world, mailed, case):
    entry = _made_at_mantle(custody_client, world)
    body = {"email": DAN, "token": TOKEN}
    who = world["alice"][0]
    if case == "another person":
        who = world["bob"][0]
    elif case == "another token":
        body["token"] = "not-the-token"
    elif case == "another address":
        body["email"] = "mallory@team.test"
    else:
        gone = dict(entry, state="revoked")
        af.ok(_pm._through_mantle(custody_client, world["alice"][1], gone,
                                  _pm._proof(world["alice"][0], gone)))
    _session(custody_client, who)
    r = custody_client.post("/auth/me/authority/invites/i-m1/mail", json=body, headers=_hdr())
    assert r.status_code in (403, 404), r.text
    assert mailed == []


def test_a_mail_that_fails_says_to_revoke(custody_client, world, monkeypatch):
    async def fails(*a, **k):
        return False
    monkeypatch.setattr(E, "is_configured", lambda: True)
    monkeypatch.setattr(E, "send_invite", fails)
    _made_at_mantle(custody_client, world)
    _session(custody_client, world["alice"][0])
    r = custody_client.post("/auth/me/authority/invites/i-m1/mail",
                            json={"email": DAN, "token": TOKEN}, headers=_hdr())
    assert r.status_code == 502 and "revoke" in r.text
    assert hashlib.sha256(TOKEN.encode()).hexdigest() == af.invite("x", TOKEN, "W")["grantee_id"]
