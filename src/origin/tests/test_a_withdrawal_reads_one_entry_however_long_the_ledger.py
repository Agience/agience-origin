"""Withdrawing an entry reads the entry before it on the same row by an index: one entry read,
however long the ledger is. A withdrawal of a fresh creation, the usual case when Mantle drops a
write, finds no earlier entry and reads none, where a walk of the log read back to entry 1 on every
call. Migration 0041 fills the row key of every entry already in the ledger."""
from __future__ import annotations

import contextlib
import importlib.util
import json
import pathlib

import pytest
import sqlalchemy as sa
from sqlalchemy import event
from sqlalchemy.orm import sessionmaker

from origin.models.authority_ledger import AuthorityEntry
from origin.services import authority_ledger as al


def _entry(seq: int, body: dict) -> AuthorityEntry:
    kind = body["kind"]
    return AuthorityEntry(seq=seq, kind=kind, body=json.dumps(body), actor="a",
                          credential_kind="person", credential_ref="r", bootstrap=False,
                          submitted_jti=f"j{seq}", body_sha256="x", prev_hash="p",
                          entry_hash=f"h{seq}", signature="s", kid="k",
                          row_key=al.row_key_of(kind, body), edge_dst=al.edge_dst_of(kind, body))


def _grant(gid: str, state: str = "active") -> dict:
    return {"kind": "grant", "grant_id": gid, "grantee_id": "p", "grantee_type": "user",
            "resource_id": "R", "actions": ["read"], "effect": "allow", "state": state,
            "expires_at": None, "max_claims": None, "target": None}


@pytest.fixture
def ledger():
    """A ledger to fill, a fresh session to read it with, and the entries each read loaded."""
    engine = sa.create_engine("sqlite://")
    AuthorityEntry.__table__.create(engine)
    Session = sessionmaker(bind=engine)
    reads: list = []

    def loaded(target, _ctx):
        reads.append(target.seq)

    def fill(*entries: AuthorityEntry) -> None:
        with Session() as db:
            db.add_all(entries)
            db.commit()

    event.listen(AuthorityEntry, "load", loaded)
    try:
        yield fill, Session, reads
    finally:
        event.remove(AuthorityEntry, "load", loaded)


def _filler(n: int) -> list:
    return [_entry(i, _grant(f"g{i}") if i % 2 else
                   {"kind": "edge.add", "src": f"s{i}", "dst": f"d{i}", "origin": True})
            for i in range(1, n + 1)]


@pytest.mark.parametrize("size", [10, 3000])
def test_withdrawing_a_fresh_creation_reads_no_earlier_entry(ledger, size):
    fill, Session, reads = ledger
    fill(*_filler(size), _entry(size + 1, _grant("new")),
         _entry(size + 2, {"kind": "edge.add", "src": "R", "dst": "new-node", "origin": True}))
    with Session() as db:
        fresh, edge = db.get(AuthorityEntry, size + 1), db.get(AuthorityEntry, size + 2)
        reads.clear()
        assert al.prior_state(db, fresh)["state"] == "retired"
        assert al.prior_state(db, edge) == {"kind": "edge.remove", "src": "R", "dst": "new-node"}
        assert not al._was_creation_edge(db, "R", "new-node", size + 2)
    assert reads == []


def test_withdrawing_a_change_restores_the_entry_before_it_on_that_row(ledger):
    fill, Session, reads = ledger
    fill(*_filler(500), _entry(501, _grant("g1", "revoked")), _entry(502, _grant("g7")),
         _entry(503, {"kind": "edge.remove", "src": "s2", "dst": "d2"}))
    with Session() as db:
        changed = db.get(AuthorityEntry, 501)
        reads.clear()
        restored = al.prior_state(db, changed)
        assert restored["grant_id"] == "g1" and restored["state"] == "active"
        assert al._was_creation_edge(db, "s2", "d2", 503)
        assert al._last_creation_parent(db, "d4") == "s4"
    # Each answer read the one entry on the row it asked about, and nothing else.
    assert reads == [1, 2, 4]


def _migration():
    path = (pathlib.Path(__file__).resolve().parents[1] / "alembic" / "versions"
            / "0041_ledger_row_key.py")
    spec = importlib.util.spec_from_file_location("m0041", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_migration_fills_every_entry_already_in_the_ledger(monkeypatch):
    engine = sa.create_engine("sqlite://")
    with engine.begin() as c:
        c.execute(sa.text("CREATE TABLE authority_ledger (seq INTEGER PRIMARY KEY, kind TEXT, "
                          "body TEXT)"))
        rows = [(1, "root", {"kind": "root", "node_id": "R"}), (2, "grant", _grant("g1")),
                (3, "edge.add", {"kind": "edge.add", "src": "R", "dst": "C", "origin": True}),
                (4, "edge.remove", {"kind": "edge.remove", "src": "R", "dst": "C"}),
                (5, "key", {"kind": "key", "grant_id": "k1"})]
        for seq, kind, body in rows:
            c.execute(sa.text("INSERT INTO authority_ledger VALUES (:s, :k, :b)"),
                      {"s": seq, "k": kind, "b": json.dumps(body)})
        m = _migration()
        monkeypatch.setattr(m, "BATCH", 2)

        class _Op:
            def get_bind(self):
                return c

            def add_column(self, table, col):
                c.execute(sa.text(f"ALTER TABLE {table} ADD COLUMN {col.name} TEXT"))

            def create_index(self, name, table, cols):
                c.execute(sa.text(f"CREATE INDEX {name} ON {table} ({', '.join(cols)})"))
        monkeypatch.setattr(m, "op", _Op())
        m.upgrade()
        got = c.execute(sa.text("SELECT seq, row_key, edge_dst FROM authority_ledger "
                                "ORDER BY seq")).fetchall()
        names = {i["name"] for i in sa.inspect(c).get_indexes("authority_ledger")}
    expect = [(1, None, None)] + [(seq, al.row_key_of(kind, body), al.edge_dst_of(kind, body))
                                  for seq, kind, body in rows[1:]]
    assert [tuple(r) for r in got] == expect
    assert {"ix_authority_ledger_row_key_seq", "ix_authority_ledger_edge_dst_seq"} <= names
