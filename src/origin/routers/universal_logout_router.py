"""Universal Logout: an identity provider ends a person's every sign-in at Origin.

`POST /auth/global-token-revocation` takes the OAuth global token revocation request a provider
sends when it logs a person out everywhere: `{"sub_id": {"format": "iss_sub", "iss", "sub"}}` or
`{"sub_id": {"format": "email", "email"}}`. It does what sign-out everywhere does
(`sign_ins.end_all_sign_ins`) and ends the person's agent approvals and job grants too: their
refresh tokens and Origin sessions end, and their not-before bound moves to now, so every token and
delegation issued to them before it is refused here at once and at every peer at its next poll of
Origin's sign-in bounds (`/auth/not-before`, every 15 s).

The provider authenticates as SCIM does, with a server credential the operator made, here with the
`universal_logout` scope: `Authorization: Bearer <client_id>:<client_secret>`. It reaches only the
people it signs in: those holding an identity from it, the node's identity provider (`auth.idp`,
whose issuer an `iss_sub` request names) or the people it provisioned by SCIM under the same
client id. Anyone else is unknown to it (404), as the request's subject would be.
"""
from __future__ import annotations

import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from origin.db.session import get_db
from origin.services.auth_service import run_kdf

universal_logout_router = APIRouter(prefix="/auth", tags=["Universal Logout"])

#: The scope a server credential needs to log people out.
SCOPE = "universal_logout"


def _refused(status: int, error: str, detail: str) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": detail}, status_code=status,
                        headers={"Cache-Control": "no-store"})


async def get_logout_provider(request: Request, db: Session = Depends(get_db)) -> str:
    """The Universal Logout authenticator: the calling credential's client id, from its bearer
    `<client_id>:<secret>` (an active server credential with the `universal_logout` scope)."""
    from origin.db import server_credentials
    from origin.services import scim

    refused = HTTPException(status_code=401, detail="unknown, inactive or not a Universal Logout credential",
                            headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"})
    try:
        client_id, secret = scim.split_bearer(request.headers.get("authorization"))
    except scim.ScimError:
        raise refused
    row = server_credentials.get_by_client_id(db, client_id)
    if (row is None or not row.is_active or SCOPE not in (row.scopes or [])
            or not await run_kdf(bcrypt.checkpw, secret.encode(), str(row.secret_hash or "").encode())):
        raise refused
    return client_id


def _provider_names(client_id: str) -> tuple[set[str], str]:
    """The identity providers this credential speaks for (`PersonIdentity.provider`), and the issuer
    an `iss_sub` request from the node's identity provider names ("" when none is set)."""
    from origin.services import scim
    from origin.services.oidc_providers import idp_block

    names, issuer = {scim.provider_of(client_id)}, ""
    block = idp_block()
    if block is not None:
        from prism.trust.identity import ProviderError, provider_for
        try:
            issuer = provider_for(block).issuer.rstrip("/")
            names.add(block["provider"])
        except ProviderError:
            pass
    return names, issuer


def _person(db: Session, sub_id: dict, names: set[str], issuer: str):
    """The person `sub_id` names among those this provider signs in, or None."""
    from origin.db import persons
    from origin.models.person_identity import PersonIdentity

    fmt = sub_id.get("format")
    if fmt == "iss_sub":
        iss, sub = str(sub_id.get("iss") or "").rstrip("/"), str(sub_id.get("sub") or "")
        if not sub:
            return None
        allowed = set(names)
        if issuer and iss != issuer:
            allowed -= {n for n in names if not n.startswith("scim:")}
        row = (db.query(PersonIdentity)
               .filter(PersonIdentity.provider.in_(allowed), PersonIdentity.subject == sub).first())
        return str(row.person_id) if row is not None else None
    if fmt == "email":
        person = persons.get_by_email(db, str(sub_id.get("email") or ""))
        if person is None:
            return None
        held = (db.query(PersonIdentity)
                .filter(PersonIdentity.person_id == person.id, PersonIdentity.provider.in_(names)).first())
        return str(person.id) if held is not None else None
    return None


@universal_logout_router.post("/global-token-revocation")
async def global_token_revocation(request: Request, client_id: str = Depends(get_logout_provider),
                                  db: Session = Depends(get_db)):
    """End every sign-in of the person the provider names. 204 once done; 404 for a person it does
    not sign in; 400 for a request it cannot read; 401 for a credential that is not one."""
    from origin.services import authority_ledger as _ledger
    from origin.services import agent_sessions
    from origin.services import signout_notice
    from origin.services.sign_ins import end_all_sign_ins

    try:
        body = await request.json()
    except ValueError:
        body = None
    sub_id = body.get("sub_id") if isinstance(body, dict) else None
    if not isinstance(sub_id, dict) or sub_id.get("format") not in ("iss_sub", "email"):
        return _refused(400, "invalid_request", "sub_id is {format: iss_sub, iss, sub} or {format: email, email}")
    names, issuer = _provider_names(client_id)
    who = _person(db, sub_id, names, issuer)
    if who is None:
        return _refused(404, "invalid_request", "no person this provider signs in has that subject")
    end_all_sign_ins(db, who)
    agent_sessions.revoke_approvals(db, person=who)   # the agents acting for them stop too
    db.commit()
    signout_notice.send_pending_now()        # the authority service hears of it at once
    _ledger.revoke_person_job_grants(db, who)
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
