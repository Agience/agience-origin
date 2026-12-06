"""What Origin deletes once an hour: accounts nobody verified (FR-027), OTP codes a day past their
expiry, and passkey challenges spent or an hour past theirs. A sign-in request writes an OTP code
or a challenge before anyone is known, so without this both tables grow with anonymous requests.

Each part runs and commits on its own, so one that fails leaves the others done.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Dict, Optional

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def sweep(db: Session, now: Optional[datetime] = None) -> Dict[str, int]:
    """One sweep: `{part: rows deleted}`, a part that failed left out and logged."""
    from origin.db import otp_codes, passkey_challenges
    from origin.services.person_service import expire_unverified

    parts = {
        "unverified accounts": lambda: expire_unverified(db, now=now),
        "otp codes": lambda: otp_codes.delete_expired(db, now=now),
        "passkey challenges": lambda: passkey_challenges.delete_expired(db, now=now),
    }
    done: Dict[str, int] = {}
    for name, run in parts.items():
        try:
            done[name] = int(run() or 0)
            db.commit()
        except Exception:                                         # noqa: BLE001
            db.rollback()
            logger.exception("hourly sweep: %s failed", name)
    logger.info("hourly sweep: %s", ", ".join(f"{n} {c}" for n, c in done.items()))
    return done
