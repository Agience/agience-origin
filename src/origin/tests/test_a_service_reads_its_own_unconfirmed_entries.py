"""A submitting service reads its own unconfirmed authority entries from Origin.

Mantle reconciles its writes against Origin's ledger rather than a table of its own, so Origin
answers it, on Mantle's bound service token, the entries it submitted that are neither confirmed
nor resolved: each `seq`, `kind`, `row_key`, `entry_hash`, `created_time` and `body`, which
Mantle judges it by with no read of the feed. An entry it
confirmed, one the operator resolved, and one another service submitted are not among them, and
any credential but the submitting peer's own is refused.
"""
from __future__ import annotations

import json

from origin.tests import authority_fixtures as af
from origin.tests import test_a_key_share_is_released_only_to_mantle as _shares

custody_client = _shares.custody_client

ROUTE = "/internal/authority/entries/unconfirmed"


def _ask(c, *, iss="mantle"):
    tok = _shares._token("GET", "-", iss=iss, htu=ROUTE)
    return c.get(ROUTE, headers={"Authorization": f"Bearer {tok}"})


def test_a_service_reads_its_own_unconfirmed_entries_and_no_others(custody_client):
    c = custody_client
    alice = af.person("alice", email="alice@team.test")
    for cid in ("W1", "W2", "W3", "W4"):
        af.ok(af.submit(c, alice[1], af.root(cid), via_session=False, batch=cid))
    from origin.db.session import SessionLocal
    from origin.models.authority_ledger import AuthorityEntry as Entry
    with SessionLocal() as db:
        mine = [r for r in db.query(Entry).order_by(Entry.seq)
                if r.submitted_by == "mantle" and not r.confirmed]
        assert len(mine) >= 4, "each root Mantle submitted waits for its confirmation"
        confirmed, resolved, theirs = mine[0], mine[1], mine[2]
        confirmed.confirmed = True
        resolved.resolved_by = "operator"
        theirs.submitted_by = "mantle-other-node"
        db.commit()
        want = [(r.seq, r.kind, r.row_key, r.entry_hash) for r in mine[3:]]
        bodies = [json.loads(r.body) for r in mine[3:]]
        skipped = {confirmed.seq, resolved.seq, theirs.seq}

    r = _ask(c)
    assert r.status_code == 200, r.text
    got = r.json()["entries"]
    assert [(e["seq"], e["kind"], e["row_key"], e["entry_hash"]) for e in got] == want
    assert all(set(e) == {"seq", "kind", "row_key", "entry_hash", "created_time", "body"}
               for e in got)
    assert [e["body"] for e in got] == bodies
    assert not {e["seq"] for e in got} & skipped


def test_any_other_credential_is_refused(custody_client):
    c = custody_client
    alice = af.person("alice", email="alice@team.test")
    assert _ask(c, iss="chorus").status_code == 403          # another anchored service
    r = c.get(ROUTE, headers={"Authorization": f"Bearer {alice[1]}"})
    assert r.status_code in (401, 403)                        # a person's own token
    assert c.get(ROUTE).status_code in (401, 403)             # no credential
    spoiled = _shares._token("GET", "-", htu="/internal/authority/feed")
    r = c.get(ROUTE, headers={"Authorization": f"Bearer {spoiled}"})
    assert r.status_code == 401                               # bound to another route
