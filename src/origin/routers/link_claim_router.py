"""Origin /auth/link-claim: the step-up that joins a provider sign-in to the account it claims.

The provider callback sends a person here when it signed in an identity Origin does not know, for
a verified address an account already has (`services.link_claims`). The page offers what that
account can prove itself with: one of its passkeys, or a code mailed to its address. A proof
links the identity to the account and completes the sign-in as that account, so the person keeps
their id. Every route is public by design: the claim id, random and short-lived, is the handle,
and only the existing account's own passkey or mailbox completes it.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from origin.db import passkey_challenges as db_challenges
from origin.db import passkey_credentials as db_passkeys
from origin.db.session import get_db
from origin.services import email_service, link_claims, otp_service, passkey_service
from origin.services import person_service
from origin.services.dependencies import kdf_admission

logger = logging.getLogger(__name__)

link_claim_router = APIRouter(prefix="/auth/link-claim", tags=["Authentication"])

_NO_STORE = {"Cache-Control": "no-store"}


def _claim(cid: str) -> link_claims.Claim:
    c = link_claims.get(cid)
    if c is None:
        raise HTTPException(status_code=404, detail="This sign-in has expired. Sign in again.")
    return c


@link_claim_router.get("", include_in_schema=False)
def link_claim_page() -> Response:
    from origin.main import _page
    return _page("link-claim.html")


@link_claim_router.get("/{cid}")
def describe(cid: str, db: Session = Depends(get_db)):
    """What the page shows: the provider, the address the code goes to (masked), and which proofs
    this account has."""
    c = _claim(cid)
    return JSONResponse({
        "provider": c.provider_label,
        "email": link_claims.masked(c.email),
        "passkey": bool(db_passkeys.list_for_person(db, c.person_id)),
        "code": bool(c.email) and email_service.is_configured(),
    }, headers=_NO_STORE)


def _complete(db: Session, c: link_claims.Claim, step_up: str) -> JSONResponse:
    """Link the identity, as the person's identity and as a co-signed ledger entry in one commit,
    and finish the sign-in as the account: `{"redirect"}` to the client."""
    from origin.routers.auth_router import federated_code_redirect
    from origin.services import authority_ledger as ledger

    if not link_claims.spend(c):
        raise HTTPException(status_code=404, detail="This sign-in has expired. Sign in again.")
    ref = f"link-claim:{c.id[:12]}"
    batch = ledger.open_batch(db, None, ref)
    try:
        person_service.link_identity(db, user_id=c.person_id, method="oidc", provider=c.provider,
                                     subject=c.subject)
        ledger.append(db, {"kind": "link", "principal_id": c.person_id, "provider": c.provider,
                           "subject": c.subject, "state": "linked"},
                      actor=ledger.Actor(c.person_id, ledger.LINK_CLAIM, ref),
                      proof={"step_up": step_up}, batch=batch)
    except (ValueError, ledger.EntryRefused) as exc:
        db.rollback()
        logger.warning("Provider identity %s not linked to account %s: %s", c.provider,
                       c.person_id, exc)
        raise HTTPException(status_code=409, detail=str(exc))
    logger.info("Provider identity %s linked to account %s after a step-up", c.provider,
                c.person_id)
    info = dict(c.user_info)
    auth_time = info.pop("auth_time", None)
    return federated_code_redirect(c.auth_request, info, auth_time,
                                   response=lambda target: JSONResponse({"redirect": target},
                                                                        headers=_NO_STORE))


@link_claim_router.post("/{cid}/passkey-options")
def passkey_options(cid: str, db: Session = Depends(get_db)):
    """A challenge for this account's passkeys, user verification required, for this claim only."""
    c = _claim(cid)
    creds = db_passkeys.list_for_person(db, c.person_id)
    if not creds:
        raise HTTPException(status_code=400, detail="This account has no passkey.")
    from webauthn import generate_authentication_options
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
    options = generate_authentication_options(
        rp_id=passkey_service._get_rp_id(),
        allow_credentials=[PublicKeyCredentialDescriptor(id=passkey_service._b64url_decode(x.id),
                                                         transports=list(x.transports or []))
                           for x in creds],
        user_verification=UserVerificationRequirement.REQUIRED, timeout=60000)
    encoded = passkey_service._serialize_authentication_options(options)
    db_challenges.create(db, challenge=encoded["challenge"], purpose=link_claims.PASSKEY_PURPOSE,
                         person_id=c.person_id)
    db.commit()
    return JSONResponse(encoded, headers=_NO_STORE)


@link_claim_router.post("/{cid}/passkey")
def passkey_proof(cid: str, body: dict = Body(...), db: Session = Depends(get_db)):
    c = _claim(cid)
    credential, challenge = body.get("credential"), body.get("challenge")
    if not isinstance(credential, dict) or not isinstance(challenge, str):
        raise HTTPException(status_code=400, detail="credential and challenge are required")
    who = passkey_service.verify_authentication(db, credential, challenge,
                                                purpose=link_claims.PASSKEY_PURPOSE,
                                                require_user_verification=True)
    db.commit()
    if who != c.person_id:
        link_claims.failed(c)
        raise HTTPException(status_code=401, detail="That passkey did not prove this account.")
    return _complete(db, c, "passkey")


@link_claim_router.post("/{cid}/code", dependencies=[Depends(kdf_admission, scope="function")])
async def send_code(cid: str, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """A code to the account's own address (never to one the request names)."""
    c = _claim(cid)
    if not c.email or not email_service.is_configured():
        raise HTTPException(status_code=503, detail="Email codes are not available on this node.")
    code = await otp_service.issue_otp(db, c.email)
    if code is not None:
        background_tasks.add_task(otp_service.deliver_otp, c.email, code)
    return JSONResponse({"sent": True, "email": link_claims.masked(c.email)}, headers=_NO_STORE)


@link_claim_router.post("/{cid}/verify", dependencies=[Depends(kdf_admission, scope="function")])
async def verify_code(cid: str, body: dict = Body(...), db: Session = Depends(get_db)):
    c = _claim(cid)
    code = str(body.get("code") or "").strip()
    who = await otp_service.verify_otp(db, c.email, code) if code and c.email else None
    if who != c.person_id:
        link_claims.failed(c)
        raise HTTPException(status_code=401, detail="Invalid or expired code")
    return _complete(db, c, "code")
