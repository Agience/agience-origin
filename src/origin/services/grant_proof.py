"""The person's proof for a grant change made through Mantle.

A token Mantle holds may not change who has access (review 12). A grant change sent through
Mantle carries instead a proof the person asked for in their own Origin session: a token Origin
signs for that one entry. It names the person (`sub`), the authority as its audience, the entry's
canonical digest (`entry_sha256`, `authority_ledger.body_digest`), and a `jti`. It lives at most
`TTL_SECONDS` and is spent on first use: the terms of `prism.trust.grant_proof`, which every
co-signer admits a proof on. It is minted only in the person's session
(`POST /auth/me/authority/grant-proof`), never from a token a node holds.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Optional

from jose import JWTError, jwt

from origin import config

from prism.trust import grant_proof as shared

AUDIENCE = shared.AUDIENCE
TOKEN_TYPE = shared.TOKEN_TYPE
TTL_SECONDS = shared.TTL_SECONDS


def issue(person_id: str, entry: dict) -> str:
    from origin.services import auth_service, authority_ledger
    claims = {"sub": str(person_id), "aud": AUDIENCE, "token_type": TOKEN_TYPE,
              "entry_sha256": authority_ledger.body_digest(entry),
              "jti": secrets.token_urlsafe(16)}
    return auth_service.create_jwt_token(claims, expires_hours=TTL_SECONDS / 3600.0)


def refusal(db, token, *, actor: str, entry: dict) -> Optional[str]:
    """Why `token` does not prove `entry` for `actor`, or None when it does. A proof that passes
    is spent here, so it is good once."""
    from origin.key_manager import get_public_key_pem
    from origin.services import key_shares
    if not isinstance(token, str) or not token:
        return "no proof"
    try:
        claims = jwt.decode(token, get_public_key_pem(), algorithms=["RS256"],
                            audience=AUDIENCE, issuer=config.AUTHORITY_ISSUER)
    except (JWTError, ValueError, TypeError):
        return "the proof is not a valid token"
    return shared.refusal(
        claims, actor=actor, entry=entry,
        spend=lambda jti, exp: key_shares.spend_token(
            db, f"grant-proof:{jti}", datetime.fromtimestamp(exp, timezone.utc)))
