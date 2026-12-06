"""A direct grant, its change and its revoke are made at Mantle on the person's proof, and nowhere
else: Origin's session holds no route that makes, changes or revokes one. A grant made and revoked
through Mantle's path leaves Mantle's digest of reach equal to Origin's.
"""
# ruff: noqa: F811
from __future__ import annotations

import pytest

from origin.tests import authority_fixtures as af
from origin.tests import operator_console_fixtures as oc
from origin.tests import test_origin_co_signs_only_changes_the_actor_may_make as _co

custody_client = _co.custody_client
world = _co.world


def _session_headers():
    from origin import config
    return {"X-Origin-Session": "1", "Origin": config.APP_URI or config.ORIGIN_URI}


@pytest.mark.parametrize("path", ["/auth/me/authority/grants",
                                  "/auth/me/authority/grants/g-bw/change",
                                  "/auth/me/authority/grants/g-bw/revoke"])
def test_the_session_makes_changes_and_revokes_no_grant(custody_client, world, path):
    oc.origin_page_session(custody_client, world["alice"][0])
    r = custody_client.post(path, json={"resource_id": "W", "grantee_id": world["carol"][0],
                                        "actions": ["read"]}, headers=_session_headers())
    assert r.status_code in (404, 405)


def _proof(person_id, entry):
    from origin.services import grant_proof
    return {"person": grant_proof.issue(person_id, entry)}


def test_a_grant_made_and_revoked_through_mantle_leaves_the_digests_equal(custody_client, world,
                                                                         monkeypatch):
    pytest.importorskip("mantle", reason="a cross-repository case: it reads Mantle's own code")
    from origin.tests import test_the_nineteenth_review_s_replica_digest as r19
    from mantle.services import authority_ledger as ml
    from jose import jwk
    from origin.key_manager import get_key_id, get_public_key_pem
    monkeypatch.setattr(ml, "_origin_keys",
                        lambda: {get_key_id(): jwk.construct(get_public_key_pem(), "RS256")})

    alice, credential = world["alice"]
    made = af.grant("g-cm", world["carol"][0], "W", ["read"])
    af.ok(af.submit(custody_client, credential, made, proof=_proof(alice, made),
                    via_session=False))
    mine, theirs = r19._digests(r19._fresh_store())
    assert mine == theirs

    gone = af.grant("g-cm", world["carol"][0], "W", ["read"], state="revoked")
    af.ok(af.submit(custody_client, credential, gone, proof=_proof(alice, gone),
                    via_session=False))
    assert _co._grant_row("g-cm").state == "revoked"
    mine_after, theirs_after = r19._digests(r19._fresh_store())
    assert mine_after == theirs_after
    assert theirs_after != theirs
