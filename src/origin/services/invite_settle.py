"""What an invite leaves behind once it stops waiting: its stored address and its record's read.

An invite's address (`InviteAddress`, BUG-069) is kept only while the invite waits to be claimed,
and its invitee reads the artifact recording it (`invread-<invite id>`, FR-004) only while it
waits too, so the Inbox shows only waiting invites. Every grant entry the ledger appends for an
invite, from any path (Origin's own session routes, or a change Mantle submits to
`/authority/entries`), is settled here once it commits (`authority_ledger.append`):

- an entry that ends the invite (revoked, retired, or spent by its last claim) deletes its address
  and revokes its record's read;
- a claim of the invite revokes the claimant's read of its record, whatever claims are left.

An invite that only expires writes no entry; its address goes at the next read of its grants.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def record_read_id(invite_id: str) -> str:
    """The grant that lets an invite's invitee read the artifact recording it (FR-004)."""
    return f"invread-{invite_id}"


def claims_of(db: Session, invite_id: str) -> int:
    from origin.models.authority_ledger import AuthorityGrant
    return db.query(AuthorityGrant).filter(AuthorityGrant.claimed_from == invite_id).count()


def pending(g, claims: int) -> bool:
    """Is this invite still waiting to be claimed: live, unexpired and not spent?"""
    if g.state != "active" or g.effect != "allow":
        return False
    if g.max_claims is not None and claims >= g.max_claims:
        return False
    if g.expires_at:
        try:
            when = datetime.fromisoformat(str(g.expires_at).replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when <= datetime.now(timezone.utc):
                return False
        except ValueError:
            pass
    return True


def forget_addresses(db: Session, *grant_ids: str) -> None:
    """Delete the stored address of each named invite that is no longer pending (BUG-069)."""
    from origin.models.authority_ledger import AuthorityGrant, InviteAddress
    gone = False
    for gid in grant_ids:
        row = db.get(InviteAddress, gid)
        if row is None:
            continue
        g = db.get(AuthorityGrant, gid)
        if g is None or not pending(g, claims_of(db, gid)):
            db.delete(row)
            gone = True
    if gone:
        db.commit()


def retire_record_read(db: Session, person: str, invite_id: str) -> None:
    """The invitee's read of the invite's record, revoked as `person`: the invitee (their own
    grant) or the inviter (admin on the record) may; anyone else leaves it for them."""
    from origin.models.authority_ledger import AuthorityGrant
    from origin.services import authority_ledger
    row = db.get(AuthorityGrant, record_read_id(invite_id))
    if row is None or row.state != "active":
        return
    entry = {"kind": "grant", "grant_id": row.grant_id, "grantee_id": row.grantee_id,
             "grantee_type": row.grantee_type, "resource_id": row.resource_id,
             "actions": [a for a in (row.actions or "").split(",") if a], "effect": row.effect,
             "state": "revoked", "expires_at": row.expires_at,
             "target": ({"kind": row.target_kind, "digest": row.target_digest}
                        if row.target_kind else None),
             "max_claims": row.max_claims}
    try:
        authority_ledger.session_entry(db, person, entry)
    except authority_ledger.EntryRefused as exc:
        logger.info("record read for %s left in place: %s", invite_id, exc)


def invite_of(entry: dict, claimed_from) -> tuple:
    """The invite a committed grant entry settles, and whether it is a claim of it; (None, False)
    for an entry about no invite."""
    if entry.get("kind") != "grant":
        return None, False
    if claimed_from:
        return str(claimed_from), True
    if entry.get("grantee_type") == "invite":
        return str(entry["grant_id"]), False
    return None, False


def settle(db: Session, person: str, invite_id: str, claimed: bool = False) -> None:
    """After an entry on `invite_id` commits: its record's read revoked as `person` when it is
    claimed or no longer pending, and its address deleted when it is no longer pending."""
    from origin.models.authority_ledger import AuthorityGrant
    g = db.get(AuthorityGrant, invite_id)
    if g is None:
        return
    if claimed or not pending(g, claims_of(db, invite_id)):
        retire_record_read(db, person, invite_id)
    forget_addresses(db, invite_id)
