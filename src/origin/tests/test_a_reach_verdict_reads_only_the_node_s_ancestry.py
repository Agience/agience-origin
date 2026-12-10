"""`/internal/authority/reach` reads the caller's grants on the node's ancestry only
(`SqlReplica.grants_held_by_on`), never every grant the caller holds: a caller with many grants
costs one verdict no more than one with a few. (`CUT_READ_AT` is lowered so 31 grants are
many.)"""
from __future__ import annotations

from origin.services import authority_ledger, authority_reach
from origin.tests import authority_fixtures as af
from origin.tests import test_origin_answers_reach_and_verifies_mantle_s_store as base

custody_client = base.custody_client


def test_a_verdict_reads_the_grants_above_the_node_and_no_others(custody_client, monkeypatch):
    c = custody_client
    alice, bob = base._world(c)
    for i in range(30):
        af.ok(af.submit(c, alice[1], af.root(f"far-{i}"), batch=f"f{i}"))
        af.ok(af.submit(c, alice[1], af.grant(f"a-far-{i}", alice[0], f"far-{i}", base.ALL),
                        batch=f"f{i}"))
        af.ok(af.submit(c, alice[1], af.grant(f"g-far-{i}", bob[0], f"far-{i}"), batch=f"g{i}"))

    full, cut = [], []
    held_by, held_by_on = (authority_ledger.SqlReplica.grants_held_by,
                           authority_ledger.SqlReplica.grants_held_by_on)

    def spy_full(self, grantee_id):
        full.append(grantee_id)
        return held_by(self, grantee_id)

    def spy_cut(self, grantee_id, resource_ids):
        rows = held_by_on(self, grantee_id, resource_ids)
        cut.append(len(rows))
        return rows

    monkeypatch.setattr(authority_reach, "CUT_READ_AT", 10)
    monkeypatch.setattr(authority_ledger.SqlReplica, "grants_held_by", spy_full)
    monkeypatch.setattr(authority_ledger.SqlReplica, "grants_held_by_on", spy_cut)

    assert base._reach(c, bob[1], "m-1", "read").json() == {"allowed": True}
    assert base._reach(c, bob[1], "m-1", "update").json() == {"allowed": False}
    assert base._reach(c, bob[1], "far-3", "read").json() == {"allowed": True}
    assert bob[0] not in full
    assert cut and max(cut) == 1
