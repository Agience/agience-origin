"""Where Origin's authority ledger is kept: every read and write of its entries goes through here.

The ledger's rules (what may be written, how an entry chains, what a withdrawal restores) live in
`services.authority_ledger`; this module only stores and finds entries. An entry carries
`seq`, `kind`, `body` (canonical JSON), the actor and credential it was written under, its chain
(`prev_hash`, `entry_hash`, Origin's `signature` and `kid`), whether it was `confirmed` or
`resolved_by` an operator, and the lookups a withdrawal reads by: `batch`, `row_key`, `edge_dst`.
"""
from __future__ import annotations

from typing import Iterable, List, Optional

from sqlalchemy.orm import Session

from origin.models.authority_ledger import AuthorityEntry

Entry = AuthorityEntry


def entry(db: Session, seq) -> Optional[Entry]:
    """Entry `seq`, or None."""
    return db.get(AuthorityEntry, int(seq)) if seq else None


def newest(db: Session) -> Optional[Entry]:
    """The entry with the highest seq, or None on an empty ledger."""
    return db.query(AuthorityEntry).order_by(AuthorityEntry.seq.desc()).first()


def entries(db: Session, *, kind: Optional[str] = None, kinds: Optional[Iterable[str]] = None,
            batch: Optional[str] = None, actor: Optional[str] = None,
            row_key: Optional[str] = None, edge_dst: Optional[str] = None,
            submitted_by: Optional[str] = None, credential_ref: Optional[str] = None,
            pending: bool = False, bootstrap: Optional[bool] = None,
            after: Optional[int] = None, before: Optional[int] = None,
            since=None, until=None, newest_first: bool = False,
            limit: Optional[int] = None) -> List[Entry]:
    """The entries matching every filter given, in seq order (`newest_first` reverses it).
    `pending` keeps those neither confirmed nor resolved; `after`/`before` bound seq exclusively,
    `since`/`until` bound created_time inclusively."""
    q = db.query(AuthorityEntry)
    for col, value in ((AuthorityEntry.kind, kind), (AuthorityEntry.batch, batch),
                       (AuthorityEntry.actor, actor), (AuthorityEntry.row_key, row_key),
                       (AuthorityEntry.edge_dst, edge_dst),
                       (AuthorityEntry.submitted_by, None if submitted_by is None else str(submitted_by)),
                       (AuthorityEntry.credential_ref, credential_ref)):
        if value is not None:
            q = q.filter(col == value)
    if kinds is not None:
        q = q.filter(AuthorityEntry.kind.in_(tuple(kinds)))
    if pending:
        q = q.filter(AuthorityEntry.confirmed.is_(False), AuthorityEntry.resolved_by.is_(None))
    if bootstrap is not None:
        q = q.filter(AuthorityEntry.bootstrap.is_(bool(bootstrap)))
    if after is not None:
        q = q.filter(AuthorityEntry.seq > int(after))
    if before is not None:
        q = q.filter(AuthorityEntry.seq < int(before))
    if since is not None:
        q = q.filter(AuthorityEntry.created_time >= since)
    if until is not None:
        q = q.filter(AuthorityEntry.created_time <= until)
    q = q.order_by(AuthorityEntry.seq.desc() if newest_first else AuthorityEntry.seq)
    if limit is not None:
        q = q.limit(int(limit))
    return q.all()


def first(db: Session, **filters) -> Optional[Entry]:
    """The first entry `entries(db, **filters)` would return, or None."""
    got = entries(db, limit=1, **filters)
    return got[0] if got else None


def add(db: Session, row: Entry) -> Entry:
    """Write a new entry, in the caller's transaction."""
    db.add(row)
    return row


def mark(db: Session, row: Entry, **fields) -> Entry:
    """Change an entry's state fields (`confirmed`, `resolved_by`, `resolved_at`), in the caller's
    transaction. Nothing else of an entry ever changes once written."""
    allowed = {"confirmed", "resolved_by", "resolved_at"}
    if set(fields) - allowed:
        raise ValueError(f"an entry's {sorted(set(fields) - allowed)} never change once written")
    for k, v in fields.items():
        setattr(row, k, v)
    return row
