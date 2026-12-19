"""Ending every sign-in of a person, in one place: sign-out everywhere (Origin's route and the notes
page), a password reset and deactivation all call `end_all_sign_ins`."""
from __future__ import annotations

import hashlib

from sqlalchemy.orm import Session


def _id(family: str) -> str:
    """A sign-in's id as the person sees it: a digest of its family, never a token's `jti`."""
    return hashlib.sha256(family.encode("utf-8")).hexdigest()[:24]


def live_sign_ins(db: Session, who: str) -> list:
    """`who`'s sign-ins that can still refresh, newest use first: each refresh-token family with a
    token neither revoked nor used, its client, the audience Origin narrows that client to (none:
    the person's full sign-in), when it began and when it was last refreshed."""
    from origin.models.refresh_token import RefreshToken
    from origin.services.auth_service import client_audience
    rows = (db.query(RefreshToken)
            .filter(RefreshToken.person_id == str(who), RefreshToken.revoked_at.is_(None))
            .all())
    families: dict = {}
    for row in rows:
        families.setdefault(row.family, []).append(row)
    out = []
    for family, tokens in families.items():
        if not any(t.used_at is None for t in tokens):
            continue                          # every token used: nothing left to refresh with
        began = min(t.issued_time for t in tokens)
        last = max(t.issued_time for t in tokens)
        client = tokens[0].client_id or ""
        out.append({"id": _id(family), "client_id": client,
                    "audience": client_audience(client), "began": began.isoformat(),
                    "last_refreshed": last.isoformat()})
    return sorted(out, key=lambda s: s["last_refreshed"], reverse=True)


def end_sign_in(db: Session, who: str, sign_in_id: str) -> int:
    """End one of `who`'s sign-ins by its id (`live_sign_ins`): its family's tokens revoked, so its
    next refresh fails. Another person's id ends nothing. Returns how many tokens were revoked;
    the caller commits."""
    from origin.models.refresh_token import RefreshToken
    from origin.services.refresh_tokens import revoke_family
    families = {row.family for row in db.query(RefreshToken.family)
                .filter(RefreshToken.person_id == str(who), RefreshToken.revoked_at.is_(None))}
    for family in families:
        if _id(family) == sign_in_id:
            return revoke_family(db, family)
    return 0


def end_all_sign_ins(db: Session, who: str) -> int:
    """Every sign-in of `who` ends: their refresh-token families, their Origin sessions, and every
    token issued to them before now, here and at every peer (`not_before.end_all`, which also queues
    the authority service's sign-out notice). Returns how many refresh-token families ended.

    Written with the caller's commit. After the commit the caller sends the notice at once
    (`signout_notice.send_pending_now`, or `send_now` from an async route); unsent, the retry loop
    sends it."""
    from origin.services import not_before, origin_session, refresh_tokens
    ended = refresh_tokens.revoke_person(db, who)
    origin_session.revoke_person(db, who)
    not_before.end_all(db, who)
    return ended
