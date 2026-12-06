"""A grant change Mantle sends on a person's token stands only on that person's proof.

A token Mantle holds changes no one's access on its own (review 12). The person asks for a proof
in their own Origin session (`POST /auth/me/authority/grant-proof`): a token bound to the one
entry, good once, for 60 seconds. The co-signer takes the change on it, and on nothing else.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from origin.tests import authority_fixtures as af
from origin.tests import operator_console_fixtures as oc
from origin.tests import test_origin_co_signs_only_changes_the_actor_may_make as _co

custody_client = _co.custody_client
world = _co.world


def _proof(person_id, entry):
    from origin.services import grant_proof
    return {"person": grant_proof.issue(person_id, entry)}


def _through_mantle(c, credential, entry, proof=None):
    return af.submit(c, credential, entry, proof=proof, via_session=False)


def test_a_proved_grant_is_co_signed_and_applied(custody_client, world):
    entry = af.grant("g-cw", world["carol"][0], "W")
    af.ok(_through_mantle(custody_client, world["alice"][1], entry,
                          _proof(world["alice"][0], entry)))
    assert _co._grant_row("g-cw").grantee_id == world["carol"][0]


def test_a_revoke_is_proved_the_same_way(custody_client, world):
    alice, credential = world["alice"]
    made = af.grant("g-cw", world["carol"][0], "W")
    af.ok(_through_mantle(custody_client, credential, made, _proof(alice, made)))
    gone = af.grant("g-cw", world["carol"][0], "W", state="revoked")
    af.ok(_through_mantle(custody_client, credential, gone, _proof(alice, gone)))
    assert _co._grant_row("g-cw").state == "revoked"


def test_no_proof_is_refused(custody_client, world):
    r = _through_mantle(custody_client, world["alice"][1], af.grant("g-cw", world["carol"][0], "W"))
    assert r.status_code == 403 and _co._grant_row("g-cw") is None


def test_a_proof_for_another_entry_is_refused(custody_client, world):
    alice = world["alice"][0]
    entry = af.grant("g-cw", world["carol"][0], "W")
    other = af.grant("g-cw", world["carol"][0], "W", ["read", "admin"])
    r = _through_mantle(custody_client, world["alice"][1], other, _proof(alice, entry))
    assert r.status_code == 403 and "another entry" in r.text
    assert _co._grant_row("g-cw") is None


def test_a_replayed_proof_is_refused(custody_client, world):
    alice, credential = world["alice"]
    made = af.grant("g-cw", world["carol"][0], "W")
    proof = _proof(alice, made)
    af.ok(_through_mantle(custody_client, credential, made, proof))
    r = _through_mantle(custody_client, credential, made, proof)
    assert r.status_code == 403 and "already used" in r.text


def test_an_expired_proof_is_refused(custody_client, world):
    from origin.services import authority_ledger, auth_service, grant_proof
    alice = world["alice"][0]
    entry = af.grant("g-cw", world["carol"][0], "W")
    then = datetime.now(timezone.utc) - timedelta(seconds=120)
    token = auth_service.create_jwt_token({
        "sub": alice, "aud": grant_proof.AUDIENCE, "token_type": grant_proof.TOKEN_TYPE,
        "entry_sha256": authority_ledger.body_digest(entry), "jti": "old",
        "iat": then.timestamp(), "exp": (then + timedelta(seconds=60)).timestamp()})
    r = _through_mantle(custody_client, world["alice"][1], entry, {"person": token})
    assert r.status_code == 403 and _co._grant_row("g-cw") is None


def test_another_person_s_proof_is_refused(custody_client, world):
    entry = af.grant("g-cw", world["carol"][0], "W")
    r = _through_mantle(custody_client, world["alice"][1], entry,
                        _proof(world["bob"][0], entry))
    assert r.status_code == 403 and "another person" in r.text


def test_a_proof_does_not_widen_what_the_person_may_grant(custody_client, world):
    """Carol holds nothing on W: her own proof lets her make no grant there."""
    carol, credential = world["carol"]
    entry = af.grant("g-cc", carol, "W", ["admin"])
    r = _through_mantle(custody_client, credential, entry, _proof(carol, entry))
    assert r.status_code == 403 and _co._grant_row("g-cc") is None


@pytest.mark.parametrize("bad", [None, {"kind": "edge"}])
def test_the_session_issues_a_proof_for_a_grant_entry_only(custody_client, world, bad):
    from origin import config
    oc.origin_page_session(custody_client, world["alice"][0])
    headers = {"X-Origin-Session": "1", "Origin": config.APP_URI or config.ORIGIN_URI}
    r = custody_client.post("/auth/me/authority/grant-proof", json={"entry": bad},
                            headers=headers)
    assert r.status_code == 400


def _session_headers():
    from origin import config
    return {"X-Origin-Session": "1", "Origin": config.APP_URI or config.ORIGIN_URI}


def test_the_session_s_proof_is_taken_by_the_co_signer(custody_client, world):
    alice = world["alice"]
    entry = af.grant("g-cw", world["carol"][0], "W")
    oc.origin_page_session(custody_client, alice[0])
    seen = af.ok(custody_client.post("/auth/me/authority/preview", json={"resource_id": "W"},
                                     headers=_session_headers()))
    r = custody_client.post("/auth/me/authority/grant-proof",
                            json={"entry": entry, "preview": seen["preview"]},
                            headers=_session_headers())
    proof = af.ok(r)
    assert proof["expires_in"] == 60
    af.ok(_through_mantle(custody_client, alice[1], entry, {"person": proof["proof"]}))


def test_a_proof_is_not_issued_without_the_session(custody_client, world):
    entry = af.grant("g-cw", world["carol"][0], "W")
    r = custody_client.post("/auth/me/authority/grant-proof", json={"entry": entry},
                            headers={"Authorization": f"Bearer {world['alice'][1]}"})
    assert r.status_code in (401, 403)


def test_a_proof_for_a_grant_to_a_person_needs_the_owner_s_confirmed_preview(custody_client, world):
    """As for a grant made in the session (review 15): the owner saw what Origin holds of the item."""
    oc.origin_page_session(custody_client, world["alice"][0])
    entry = af.grant("g-cw", world["carol"][0], "W")
    for preview in (None, "0" * 64):
        r = custody_client.post("/auth/me/authority/grant-proof",
                                json={"entry": entry, **({"preview": preview} if preview else {})},
                                headers=_session_headers())
        assert r.status_code == 409 and "preview" in r.text


def test_a_revoke_needs_no_preview(custody_client, world):
    oc.origin_page_session(custody_client, world["alice"][0])
    gone = af.grant("g-bw", world["bob"][0], "W", ["read", "share"], state="revoked")
    r = custody_client.post("/auth/me/authority/grant-proof", json={"entry": gone},
                            headers=_session_headers())
    assert r.status_code == 200 and r.json()["proof"]


def test_a_proved_deny_is_co_signed_for_admin_on_the_resource(custody_client, world):
    alice, credential = world["alice"]
    deny = af.grant("g-cd", world["carol"][0], "W", effect="deny")
    af.ok(_through_mantle(custody_client, credential, deny, _proof(alice, deny)))
    assert _co._grant_row("g-cd").effect == "deny"


def test_a_proved_deny_by_someone_without_admin_is_refused(custody_client, world):
    """Bob holds read and share on W: his own proof makes no deny there."""
    bob, credential = world["bob"]
    deny = af.grant("g-cd", world["carol"][0], "W", effect="deny")
    r = _through_mantle(custody_client, credential, deny, _proof(bob, deny))
    assert r.status_code == 403 and _co._grant_row("g-cd") is None


def test_a_proved_change_of_actions_is_co_signed(custody_client, world):
    alice, credential = world["alice"]
    made = af.grant("g-cw", world["carol"][0], "W")
    af.ok(_through_mantle(custody_client, credential, made, _proof(alice, made)))
    wider = af.grant("g-cw", world["carol"][0], "W", ["read", "update"])
    af.ok(_through_mantle(custody_client, credential, wider, _proof(alice, wider)))
    assert set(_co._grant_row("g-cw").actions.split(",")) == {"read", "update"}


def test_a_proved_grant_carrying_evict_is_co_signed(custody_client, world):
    alice, credential = world["alice"]
    entry = af.grant("g-ce", world["carol"][0], "W", ["read", "evict"])
    af.ok(_through_mantle(custody_client, credential, entry, _proof(alice, entry)))
    assert "evict" in _co._grant_row("g-ce").actions.split(",")


def _invite(state="active"):
    return af.invite("i-cw", "claim-token", "W", target=("email", "dan@team.test"), max_claims=1,
                     state=state)


def test_a_proved_invite_is_co_signed_and_closed_the_same_way(custody_client, world):
    alice, credential = world["alice"]
    made = _invite()
    af.ok(_through_mantle(custody_client, credential, made, _proof(alice, made)))
    assert _co._grant_row("i-cw").grantee_type == "invite"
    gone = _invite(state="revoked")
    af.ok(_through_mantle(custody_client, credential, gone, _proof(alice, gone)))
    assert _co._grant_row("i-cw").state == "revoked"


def test_an_invite_without_a_proof_or_on_another_s_is_refused(custody_client, world):
    made = _invite()
    for proof in (None, _proof(world["bob"][0], made)):
        r = _through_mantle(custody_client, world["alice"][1], made, proof)
        assert r.status_code == 403 and _co._grant_row("i-cw") is None


def test_a_proof_does_not_let_someone_without_share_invite(custody_client, world):
    carol, credential = world["carol"]
    made = _invite()
    r = _through_mantle(custody_client, credential, made, _proof(carol, made))
    assert r.status_code == 403 and _co._grant_row("i-cw") is None


def test_the_session_issues_an_invite_s_proof(custody_client, world):
    oc.origin_page_session(custody_client, world["alice"][0])
    r = custody_client.post("/auth/me/authority/grant-proof", json={"entry": _invite()},
                            headers=_session_headers())
    assert r.status_code == 200 and r.json()["proof"]
