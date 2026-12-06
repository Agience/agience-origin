"""The sign-out notice Origin, the identity issuer, sends the authority service.

A node may run an authority service beside Origin (agience-authority). It admits a person's
credential until that credential expires unless it hears the person signed out, so when a person's
sign-ins all end (`not_before.end_all`: sign-out everywhere, on Origin's own route or the notes
page, and deactivation), Origin signs one notice for them and posts it to the service at
`POST /internal/authority/signed-out` as `{"notice": JWT}`. The notice names the person (`sub`),
the authority as its audience, `token_type` "signout", the sign-out time (`iat`), its expiry and a
`jti`; the service refuses every credential issued before it.

`config.AUTHORITY_SERVICE_URI` names the service. Empty, no notice is made or sent.

A notice is kept in `signout_notices` until the service takes it: answered 2xx, or 409 (it already
has that `jti`). Any other answer, a refusal, a timeout or a service that is down leaves it kept,
and it is sent again on the next pass: at once after the sign-out (`send_now`, `send_pending_now`)
and every RETRY_SECONDS from start (`main`). A notice past its expiry is dropped unsent: the service
would refuse it, and every credential it ends has expired by then.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy.orm import Session

from origin import config
from prism.trust import grant_proof

logger = logging.getLogger(__name__)

TOKEN_TYPE = "signout"
#: How long a notice is good for, and so how long Origin keeps sending one the service has not
#: taken: past the longest credential the service would admit.
TTL_SECONDS = 30 * 24 * 3600
#: How often the pending notices are sent again.
RETRY_SECONDS = 60
#: How long one post may take.
TIMEOUT_SECONDS = 5.0
PATH = "/internal/authority/signed-out"


def service() -> str:
    """The authority service's base URL, or "" when none is configured."""
    return (getattr(config, "AUTHORITY_SERVICE_URI", "") or "").strip().rstrip("/")


def queue(db: Session, person_id: str) -> Optional[str]:
    """A signed notice that person_id signed out, added to db for the caller's commit; its jti, or
    None when no authority service is configured."""
    if not service():
        return None
    from origin.models.authority_ledger import SignoutNotice
    from origin.services import auth_service
    jti = secrets.token_urlsafe(16)
    token = auth_service.create_jwt_token(
        {"sub": str(person_id), "aud": grant_proof.AUDIENCE, "token_type": TOKEN_TYPE, "jti": jti},
        expires_hours=TTL_SECONDS / 3600.0)
    db.add(SignoutNotice(jti=jti, token=token,
                         expires_at=datetime.now(timezone.utc) + timedelta(seconds=TTL_SECONDS)))
    return jti


def post(url: str, token: str) -> Optional[int]:
    """POST the notice to url: the answer's status, or None when the service did not answer."""
    import httpx
    try:
        return httpx.post(url, json={"notice": token}, timeout=TIMEOUT_SECONDS).status_code
    except httpx.HTTPError as exc:
        logger.warning("authority service did not take a sign-out notice (%s)", type(exc).__name__)
        return None


def taken(status: Optional[int]) -> bool:
    """Whether the service has the notice: it took it now (2xx) or already had it (409)."""
    return status is not None and (200 <= status < 300 or status == 409)


def send_pending(db: Session, send: Optional[Callable[[str, str], Optional[int]]] = None) -> int:
    """Each kept notice sent to the service and dropped once taken; one past its expiry dropped
    unsent. Returns how many the service took."""
    from origin.models.authority_ledger import SignoutNotice
    base = service()
    if not base:
        return 0
    send = send or post
    now, took = datetime.now(timezone.utc), 0
    for row in db.query(SignoutNotice).order_by(SignoutNotice.expires_at).all():
        expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
        if expires <= now:
            db.delete(row)
            continue
        status = send(base + PATH, row.token)
        if taken(status):
            db.delete(row)
            took += 1
        elif status is not None:
            logger.warning("authority service answered a sign-out notice with %s; kept to send again",
                           status)
    db.commit()
    return took


def send_pending_now() -> int:
    """send_pending in a session of its own, for a route after its commit or the retry loop."""
    if not service():
        return 0
    from origin.db.session import SessionLocal
    with SessionLocal() as db:
        return send_pending(db)


async def send_now() -> int:
    """send_pending_now off the event loop."""
    if not service():
        return 0
    return await asyncio.to_thread(send_pending_now)


async def resend_forever() -> None:
    """Every RETRY_SECONDS, the notices the service has not taken are sent again."""
    while True:
        await asyncio.sleep(RETRY_SECONDS)
        try:
            await send_now()
        except Exception:
            logger.exception("sending kept sign-out notices failed")
