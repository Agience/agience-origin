"""Invites on an item only Mantle's core holds: Origin keeps what is about the person, the core
decides reach.

A workspace made on the core is unknown to Origin's replica, and Origin is not taught it: the core
alone decides who reaches it. Origin still holds every address and mails every invite, so the
address and the mailed link never reach Mantle (review 13). For such an invite Origin keeps a
`CoreInvite` row, written when the person who made it at Mantle asks Origin to mail it: the opaque
item id Mantle named, the digest of the invitee's canonical address, the hash of the claim token,
the name the owner confirmed, and the sender. It is no ledger entry and no replica entry.

The invite page (`invite-context`), the Inbox (`invites/incoming`) and accept, decline and claim
answer from that row when the token or id is one. A claim is the invitee's own, in their Origin
session: their verified address must be the one the invite names. Origin then hands Mantle the
claim (`POST /grants/claim/origin` on `config.MANTLE_URI`): the invite token's hash (and the
token, when the claimant holds it), the claimant's principal and their address's digest, on
Origin's own platform service JWT (audience `mantle`), which Mantle takes from Origin alone. Origin
vouches for the claimant; Mantle finds its core invite by the hash, checks the digest (and the
token, when sent) and writes the grant. Origin writes no reach.
"""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from origin import config

logger = logging.getLogger(__name__)

#: Origin's claim call to Mantle goes on its platform service JWT, addressed to Mantle, short-lived.
CLAIM_AUDIENCE = "mantle"
CLAIM_TTL_SECONDS = 60
CLAIM_PATH = "/grants/claim/origin"
#: What Mantle's refusals mean: unknown invite, a mismatch, spent or past its claim limit.
CLAIM_REFUSALS = (403, 404, 410)
CLAIM_TIMEOUT_SECONDS = 15.0
#: The actions a core invite can name, as Mantle's grants carry them.
ACTIONS = ("create", "read", "update", "delete", "evict", "invoke", "add", "share", "admin")


class ClaimRefused(Exception):
    """Mantle did not write the claim: `status` is what the claimant is answered."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def by_token(db: Session, token: str):
    """The core invite this claim token opens, or None."""
    from origin.models.authority_ledger import CoreInvite
    return db.query(CoreInvite).filter(CoreInvite.token_hash == token_hash(token)).first()


def by_id(db: Session, invite_id: str):
    from origin.models.authority_ledger import CoreInvite
    return db.get(CoreInvite, invite_id)


def kept_actions(actions) -> Optional[str]:
    """actions as a core invite keeps them: the known names (ACTIONS) given, in ACTIONS order,
    comma-joined; None when none is given. Raises ValueError for anything else."""
    if actions is None:
        return None
    if not isinstance(actions, list) or any(a not in ACTIONS for a in actions):
        raise ValueError("actions names only %s" % ", ".join(ACTIONS))
    return ",".join(a for a in ACTIONS if a in actions) or None


def actions_of(row) -> list:
    """The actions a core invite names, as its maker sent them; empty when none were."""
    return [a for a in (getattr(row, "actions", None) or "").split(",") if a]


def record(db: Session, *, invite_id: str, inviter: str, email: str, token: str,
           resource_id: str, resource_name: str, actions=None):
    """The core invite invite_id, kept as its maker asks Origin to mail it: written once, and
    mailed again only by the same maker with the same token to the same address. actions, what
    the maker says it grants, is kept for the invite page (kept_actions). Raises ValueError
    naming what does not match an invite already kept under this id."""
    from origin.models.authority_ledger import CoreInvite
    from origin.services.authority_ledger import target_digest

    digest = target_digest("email", email)
    held = db.get(CoreInvite, invite_id)
    if held is not None:
        if held.inviter != inviter:
            raise ValueError("no invite with this id that you made")
        if held.token_hash != token_hash(token):
            raise ValueError("the token is not this invite's")
        if held.target_digest != digest:
            raise ValueError("the address is not the one this invite names")
        return held
    if by_token(db, token) is not None:
        raise ValueError("the token is not this invite's")
    row = CoreInvite(invite_id=invite_id, resource_id=resource_id, target_digest=digest,
                     token_hash=token_hash(token), resource_name=resource_name, inviter=inviter,
                     actions=kept_actions(actions))
    db.add(row)
    db.commit()
    return row


def pending(row) -> bool:
    return row.claimed_at is None and row.declined_at is None


def state_for(row, person: str) -> str:
    if row.claimed_by and row.claimed_by == person:
        return "accepted"
    if row.declined_at is not None:
        return "retired"
    return "active" if pending(row) else "spent"


def address_digest(db: Session, person: str) -> Optional[str]:
    """The digest of the person's verified address, or None when it is not verified."""
    from origin.services import authority_ledger
    email, verified = authority_ledger.reach(db).r.identity(person) or ("", False)
    if not verified or "@" not in email:
        return None
    return authority_ledger.target_digest("email", email)


def names(db: Session, person: str, row) -> bool:
    """Does the invite name this person's verified address?"""
    digest = address_digest(db, person)
    return digest is not None and digest == row.target_digest


def incoming(db: Session, person: str) -> list:
    """The pending core invites to the person's verified address."""
    from origin.models.authority_ledger import CoreInvite
    digest = address_digest(db, person)
    if digest is None:
        return []
    return (db.query(CoreInvite)
            .filter(CoreInvite.target_digest == digest, CoreInvite.claimed_at.is_(None),
                    CoreInvite.declined_at.is_(None)).all())


def claim_token() -> str:
    """Origin's platform service JWT for the claim call: Origin speaks as itself."""
    from origin.service_identity import sign_service_jwt
    return sign_service_jwt(audience=CLAIM_AUDIENCE, ttl_seconds=CLAIM_TTL_SECONDS)


def post_claim(url: str, bearer: str, body: dict):
    """POST the claim to Mantle: (status, json or None), or (None, None) when it did not answer."""
    import httpx
    try:
        r = httpx.post(url, json=body, headers={"Authorization": f"Bearer {bearer}"},
                       timeout=CLAIM_TIMEOUT_SECONDS)
    except httpx.HTTPError as exc:
        logger.warning("Mantle did not answer an invite claim (%s)", type(exc).__name__)
        return None, None
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


def claim(db: Session, row, person: str, token: Optional[str] = None, *, send=None) -> dict:
    """Claim the core invite row for person, whose verified address it names, through Mantle: the
    grant Mantle wrote, as {resource_id, grant_id}. The invite is named by its token's hash, which
    the signed claim carries; the token goes too when the claimant holds it (the mailed link), not
    when they accept in the app. The row is marked claimed only once Mantle has written the grant.
    Raises ClaimRefused with the status to answer."""
    digest = address_digest(db, person)
    if digest is None:
        raise ClaimRefused(403, "verify your email address first: an invite is matched to a "
                                "verified address")
    if digest != row.target_digest:
        raise ClaimRefused(403, "this invite does not name you")
    if not pending(row):
        raise ClaimRefused(410, "this invite has been used")
    if not config.MANTLE_URI:
        raise ClaimRefused(503, "Origin has no Mantle configured to claim it with")
    body = {"invite_hash": row.token_hash, "principal_id": person, "address_digest": digest,
            **({"token": token} if token else {})}
    status, answer = (send or post_claim)(
        config.MANTLE_URI.rstrip("/") + CLAIM_PATH, claim_token(), body)
    if status is None:
        raise ClaimRefused(502, "Mantle did not answer; try again")
    if not 200 <= status < 300:
        detail = (answer or {}).get("detail") if isinstance(answer, dict) else None
        raise ClaimRefused(status if status in CLAIM_REFUSALS else 502,
                           str(detail or f"Mantle refused the claim ({status})"))
    grant = answer if isinstance(answer, dict) else {}
    row.claimed_at = datetime.now(timezone.utc)
    row.claimed_by = person
    db.commit()
    return {"resource_id": grant.get("resource_id") or row.resource_id, "grant_id": grant.get("id")}


def decline(db: Session, row) -> None:
    row.declined_at = datetime.now(timezone.utc)
    db.commit()
