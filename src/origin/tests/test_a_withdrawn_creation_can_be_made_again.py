"""A creation edge withdrawn by its compensation leaves no deleted node behind.

Mantle co-signs a creation with Origin and then writes it. When its store changed meanwhile, the
write is dropped and the creation withdrawn (`edge.remove` with `compensates`). The node was never
made, so it is not gone: the same create, under the same id, is co-signed when it runs again. A
seed's ids are derived, so without this a create that lost one race could never be seeded again.
A real removal still deletes the node, and a deleted node still takes no edge.
"""
from __future__ import annotations

import uuid

from origin.tests import authority_fixtures as af
from origin.tests import test_review21_a_secret_is_used_only_on_origin_s_verdict as r21

custody_client = r21.custody_client
ALL = r21.ALL


def _seq(receipt: dict) -> int:
    return int(receipt.get("seq") or (receipt.get("receipt") or {}).get("seq"))


def test_a_withdrawn_creation_leaves_its_node_unseen_and_the_create_runs_again(custody_client):
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger as al

    c = custody_client
    olga = af.person("Olga")
    R, C = str(uuid.uuid4()), "c-" + uuid.uuid4().hex[:8]
    af.ok(af.submit(c, olga[1], af.root(R), batch="r"))
    af.ok(af.submit(c, olga[1], af.grant("g-r", olga[0], R, ALL), batch="r"))
    added = af.ok(af.submit(c, olga[1], af.edge(R, C), batch="r2"))
    r = af.submit(c, olga[1], af.unedge(R, C), compensates=_seq(added), batch="r2",
                  via_session=False)
    assert r.status_code == 200, r.text
    with SessionLocal() as db:
        rc = al.reach(db)
        assert rc.r.node(C) is None and not rc.gone(C)
        assert al.replay(db).nodes.get(C) is None
        ok, detail = al.verify_chain(db)
        assert ok, detail

    # The create runs again, under the same id, and holds.
    af.ok(af.submit(c, olga[1], af.edge(R, C), batch="r3"))
    with SessionLocal() as db:
        rc = al.reach(db)
        assert rc.r.node(C) is not None and not rc.gone(C)
        ok, detail = al.verify_chain(db)
        assert ok, detail


def test_a_real_removal_still_deletes_the_node_and_it_takes_no_edge(custody_client):
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger as al

    c = custody_client
    olga = af.person("Olga")
    R, D = str(uuid.uuid4()), "d-" + uuid.uuid4().hex[:8]
    af.ok(af.submit(c, olga[1], af.root(R), batch="r"))
    af.ok(af.submit(c, olga[1], af.grant("g-r", olga[0], R, ALL), batch="r"))
    af.ok(af.submit(c, olga[1], af.edge(R, D), batch="r2"))
    af.ok(af.submit(c, olga[1], af.unedge(R, D), batch="r3", via_session=False))
    with SessionLocal() as db:
        assert al.reach(db).gone(D)
    again = af.submit(c, olga[1], af.edge(R, D), batch="r4")
    assert again.status_code == 409, again.text
