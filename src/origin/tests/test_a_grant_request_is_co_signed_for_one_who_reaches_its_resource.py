"""A grant request confers nothing, so Origin co-signs one filed by anyone who reaches some action
on its resource, on the token Mantle holds, as Mantle's `/grants/requests` files it. The one who
asked may withdraw it (`refused`). Applying it (`active`) is a grant like any other: Admin on the
resource, in the person's Origin session.
"""
from __future__ import annotations

from origin.tests import authority_fixtures as af
from origin.tests import test_origin_co_signs_only_changes_the_actor_may_make as _cosign

custody_client = _cosign.custody_client
world = _cosign.world
_count, _grant_row = _cosign._count, _cosign._grant_row


def _request(gid, grantee, state="requested"):
    return af.grant(gid, grantee, "W", ["read"], state=state)


def test_one_who_reaches_the_resource_files_a_request(custody_client, world):
    """Bob holds read and share on `W`, not Admin: his request for Carol is co-signed and grants
    her nothing."""
    receipt = af.ok(af.submit(custody_client, world["bob"][1],
                              _request("q-1", world["carol"][0]), via_session=False))
    assert receipt["outcome"] == "appended"
    assert _grant_row("q-1").state == "requested"


def test_one_who_reaches_nothing_is_refused(custody_client, world):
    n = _count()
    r = af.submit(custody_client, world["carol"][1], _request("q-2", world["carol"][0]),
                  via_session=False)
    assert r.status_code == 403 and "reaches some action" in r.json()["detail"]
    assert _count() == n and _grant_row("q-2") is None


def test_the_one_who_asked_withdraws_it_and_no_one_else_who_is_not_admin(custody_client, world):
    bob, carol = world["bob"], world["carol"]
    af.ok(af.submit(custody_client, bob[1], _request("q-3", carol[0]), via_session=False))
    r = af.submit(custody_client, carol[1], _request("q-3", carol[0], state="refused"),
                  via_session=False)
    assert r.status_code == 403
    af.ok(af.submit(custody_client, bob[1], _request("q-3", carol[0], state="refused"),
                    via_session=False))
    assert _grant_row("q-3").state == "refused"


def test_applying_a_request_still_needs_admin(custody_client, world):
    bob, carol = world["bob"], world["carol"]
    af.ok(af.submit(custody_client, bob[1], _request("q-4", carol[0]), via_session=False))
    r = af.submit(custody_client, bob[1], _request("q-4", carol[0], state="active"))
    assert r.status_code == 403 and _grant_row("q-4").state == "requested"
    af.ok(af.submit(custody_client, world["alice"][1], _request("q-4", carol[0], state="active")))
    assert _grant_row("q-4").state == "active"
