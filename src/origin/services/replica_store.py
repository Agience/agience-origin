"""Where Origin keeps the reach the ledger states: its nodes, grants, edges and roots. Every read and
write of those rows goes through here, as every ledger entry goes through `ledger_store`, so one
store can hold the ledger and its rows and commit each entry with the rows it changes.

A table is one of NODES, GRANTS, EDGES, ROOTS, JOB_GRANTS and KEYS. `get` reads a row by its key (an edge's key is
`(src, dst)`); `find` reads the rows whose columns equal what is given, with `null` and `not_null`
naming columns that must be empty or set and `among` a column's allowed values; `put` and `remove`
write, in the caller's transaction.
"""
from __future__ import annotations

from typing import Iterable, List, Mapping, Optional

from sqlalchemy.orm import Session

from origin.models.authority_ledger import (
    AuthorityEdge, AuthorityGrant, AuthorityJobGrant, AuthorityKey, AuthorityNode, AuthorityRoot,
)

NODES, GRANTS, EDGES, ROOTS = AuthorityNode, AuthorityGrant, AuthorityEdge, AuthorityRoot
JOB_GRANTS, KEYS = AuthorityJobGrant, AuthorityKey


def get(db: Session, table, key):
    """The row of `table` whose key is `key`, or None."""
    return db.get(table, key)


def _query(db: Session, table, null: Iterable[str], not_null: Iterable[str],
           among: Optional[Mapping[str, Iterable]], eq: dict):
    q = db.query(table)
    for col, value in eq.items():
        q = q.filter(getattr(table, col) == value)
    for col in null:
        q = q.filter(getattr(table, col).is_(None))
    for col in not_null:
        q = q.filter(getattr(table, col).isnot(None))
    for col, values in (among or {}).items():
        q = q.filter(getattr(table, col).in_(tuple(values)))
    return q


def find(db: Session, table, *, null: Iterable[str] = (), not_null: Iterable[str] = (),
         among: Optional[Mapping[str, Iterable]] = None, order_by=(),
         limit: Optional[int] = None, **eq) -> List:
    """The rows of `table` matching every condition, ordered by `order_by` (a column or a tuple of
    them, `-col` for descending) when given."""
    q = _query(db, table, null, not_null, among, eq)
    for name in ((order_by,) if isinstance(order_by, str) else order_by):
        col = getattr(table, name.lstrip("-"))
        q = q.order_by(col.desc() if name.startswith("-") else col)
    if limit is not None:
        q = q.limit(int(limit))
    return q.all()


def first(db: Session, table, **conditions):
    """The first row `find` would return, or None."""
    got = find(db, table, limit=1, **conditions)
    return got[0] if got else None


def count(db: Session, table, *, null: Iterable[str] = (), not_null: Iterable[str] = (),
          among: Optional[Mapping[str, Iterable]] = None, **eq) -> int:
    """How many rows of `table` match."""
    return _query(db, table, null, not_null, among, eq).count()


def put(db: Session, row):
    """Write a row, new or changed, in the caller's transaction. A row read here and then changed
    is put again: the store keeps only what is put."""
    db.add(row)
    return row


def remove(db: Session, row) -> None:
    """Delete a row, in the caller's transaction."""
    db.delete(row)
