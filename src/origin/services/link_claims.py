"""A person's first sign-in through a provider, joined to the account they already have.

A provider sign-in whose identity Origin does not know yet, for a verified address that already
belongs to an account, is not refused and is not joined by the address alone. It becomes a claim:
the person proves the existing account by one step-up, a passkey of that account or a code mailed
to its address, and only then is the identity linked (`person_service.link_identity`) and the
sign-in completed as that account. The person keeps their id, and with it their grants and keys.

A claim lives ten minutes in this process, as a sign-in in flight does (`auth_router`'s
`pkce_challenges`), takes at most five failed proofs, and is spent by its first success. Its id
is random and is the only handle the page holds; the provider's identity and the sign-in request
stay here. Without the step-up nothing is linked: the token exchange still refuses the identity
(`person_service.IdentityLinkRefused`).
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

TTL = timedelta(minutes=10)
MAX_FAILURES = 5
#: The passkey challenge purpose for a claim: a sign-in or step-up challenge never proves one.
PASSKEY_PURPOSE = "link-claim"


@dataclass
class Claim:
    id: str
    person_id: str
    email: str
    provider: str
    subject: str
    provider_label: str
    #: The sign-in's own payload and request, completed as they would have been without the claim.
    user_info: dict
    auth_request: dict
    created: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    failures: int = 0

    def live(self, now: Optional[datetime] = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return now - self.created <= TTL and self.failures < MAX_FAILURES


_claims: dict[str, Claim] = {}


def _prune(now: datetime) -> None:
    for cid in [cid for cid, c in _claims.items() if not c.live(now)]:
        _claims.pop(cid, None)


def needed(db, provider: str, subject: str, email: str, email_verified: bool):
    """The existing person a provider sign-in would join, or None: only for an identity Origin
    does not know, an address the provider verified, and an account already at that address."""
    from origin.services import person_service
    from origin.services.email_address import lookup_email

    if not email_verified or not email:
        return None
    if person_service.get_user_by_oidc_identity(db, provider, subject) is not None:
        return None
    return person_service.get_user_by_email(db, lookup_email(email))


def begin(person, *, provider: str, subject: str, provider_label: str, user_info: dict,
          auth_request: dict) -> str:
    now = datetime.now(timezone.utc)
    _prune(now)
    cid = secrets.token_urlsafe(32)
    _claims[cid] = Claim(id=cid, person_id=str(person.id), email=person.email or "",
                         provider=provider, subject=subject, provider_label=provider_label,
                         user_info=dict(user_info), auth_request=dict(auth_request), created=now)
    return cid


def get(cid: str) -> Optional[Claim]:
    c = _claims.get(cid or "")
    if c is None or not c.live():
        _claims.pop(cid or "", None)
        return None
    return c


def failed(c: Claim) -> None:
    c.failures += 1
    if not c.live():
        _claims.pop(c.id, None)


def spend(c: Claim) -> bool:
    """True once: the claim is removed by its first success."""
    return _claims.pop(c.id, None) is not None


def masked(email: str) -> str:
    """The address the code goes to, shown as `j***@example.com`."""
    local, _, domain = (email or "").partition("@")
    if not domain:
        return ""
    return (local[:1] + "***@" + domain) if local else "***@" + domain


def clear() -> None:
    _claims.clear()
