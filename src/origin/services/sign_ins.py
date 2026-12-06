"""Ending every sign-in of a person, in one place: sign-out everywhere (Origin's route and the notes
page), a password reset and deactivation all call `end_all_sign_ins`."""
from __future__ import annotations

from sqlalchemy.orm import Session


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
