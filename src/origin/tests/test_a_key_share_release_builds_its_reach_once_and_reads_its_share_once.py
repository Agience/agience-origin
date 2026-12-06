"""A key share release builds the authority reach once and reads the share once.

Mantle asks for a share on every key open under threshold custody. Each `authority_ledger.reach`
walks the ledger's head with a fresh memo, so a release that built it for the credential's job
reach, again for its own walk, and a third time for a child's credential repeated every walk; and
it read the share's row three times. Now one reach serves the whole release, and the row is read
once, opened from that read, and its `pending` taken from it.
"""
from __future__ import annotations

import pytest
from sqlalchemy import event

from origin.services import authority_ledger, key_shares
from origin.tests import authority_fixtures as af
from origin.tests import test_a_job_s_delegation_opens_only_its_grant_s_artifacts as _job
from origin.tests.test_a_release_is_decided_by_origin_s_own_walk import world  # noqa: F401

custody_client = _job.custody_client
people = _job.people


@pytest.fixture
def counted(monkeypatch):
    """How many reaches were built and how many share rows were read, per release."""
    counts = {"reach": 0, "share_reads": 0}
    real = authority_ledger.reach

    def counting(db):
        counts["reach"] += 1
        return real(db)

    monkeypatch.setattr(authority_ledger, "reach", counting)

    from sqlalchemy.engine import Engine

    def on_execute(conn, cursor, statement, params, context, executemany):
        sql = statement.lower()
        if sql.lstrip().startswith("select") and "key_custody_share" in sql \
                and "key_custody_share_history" not in sql:
            counts["share_reads"] += 1

    event.listen(Engine, "before_cursor_execute", on_execute)
    yield counts
    event.remove(Engine, "before_cursor_execute", on_execute)


def _reset(counts):
    counts.update(reach=0, share_reads=0)


def test_a_person_s_release_builds_one_reach_and_reads_the_share_once(
        custody_client, world, counted):  # noqa: F811
    bob = world["bob"][1]
    _reset(counted)
    r = af.release(custody_client, "ck:C", bob)
    assert r.status_code == 200, r.text
    assert (counted["reach"], counted["share_reads"]) == (1, 1), counted


def test_a_job_s_release_builds_one_reach_and_reads_the_share_once(
        custody_client, people, counted):
    c, alice = custody_client, people["alice"]
    _job._armed(c, alice)
    tok = _job._job_delegation(alice[0])
    _reset(counted)
    r = af.release(c, alice[0], tok, artifact="t-1")
    assert r.status_code == 200, r.text
    assert (counted["reach"], counted["share_reads"]) == (1, 1), counted


def test_a_share_that_does_not_decrypt_is_still_refused_503(custody_client, world, monkeypatch):  # noqa: F811
    def unreadable(row):
        raise key_shares.ShareUnreadable(row.principal_id)

    monkeypatch.setattr(key_shares, "open_share", unreadable)
    r = af.release(custody_client, "ck:C", world["bob"][1])
    assert r.status_code == 503
