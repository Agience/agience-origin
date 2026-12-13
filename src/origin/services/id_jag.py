"""An identity assertion grant (ID-JAG) exchanged for Origin's delegation, under the admin's policy.

An identity provider the admin trusts issues an ID-JAG to a client (an agent) for a person: a JWT
of type `oauth-id-jag+jwt`, addressed to this authority. The client presents it at
`POST /auth/token` with the JWT bearer grant (RFC 7523, `grant_type` jwt-bearer, `assertion` the
ID-JAG). Origin checks it once, here:

- the issuer is one the admin configured (`config.ID_JAG_ISSUERS`), and its signature, issuer,
  audience (this authority's issuer) and expiry hold, through that provider's block in the shared
  contract (`prism.trust.identity`), so no provider is named outside its adapter;
- the header's `typ` is `oauth-id-jag+jwt`, and its `jti` has not been presented before;
- the person is the one a sign-in through that provider recorded for its subject;
- the block's policy allows that client for that person.

The answer is Origin's delegation: `sub` the person, `act.sub` the client, addressed to Mantle,
never longer than `MAX_TTL` nor past the assertion. No consent is asked: the admin's policy is the
consent. A block:

    {"provider": "<kind>", "issuer": "<iss>", "name": "<provider its sign-in records>",
     "jwks": {...} | "jwks_uri": "https://...",
     "allow": [{"client_id": "<client>", "people": ["*"] | ["<person id>", ...],
                "groups": ["<provider group>", ...]}]}

A rule allows its client for a person it lists by id, for every person (`"*"`), or for a person
whose assertion carries one of its groups (the block's `groups_claim`). With no rule for the
client, the grant is refused.
"""
from __future__ import annotations

import logging
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from origin import config

logger = logging.getLogger(__name__)

GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TYP = "oauth-id-jag+jwt"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
#: The longest an exchanged delegation lives, as `/internal/delegation-token`'s.
MAX_TTL = 600
_REFETCH_S = 60.0

_lock = threading.Lock()
_keys: Dict[str, Tuple[float, list]] = {}


def _blocks() -> Dict[str, Tuple[Any, Mapping[str, Any]]]:
    """Each configured issuer, with its provider. A block no provider can use is skipped, logged."""
    from prism.trust.identity import ProviderError, provider_for
    out: Dict[str, Tuple[Any, Mapping[str, Any]]] = {}
    for cfg in getattr(config, "ID_JAG_ISSUERS", None) or []:
        try:
            p = provider_for(cfg)
        except ProviderError as exc:
            logger.warning("id-jag: issuer block ignored: %s", exc)
            continue
        out[p.issuer] = (p, cfg)
    return out


async def _fetch_keys(p: Any, cfg: Mapping[str, Any]) -> list:
    import httpx
    uri = str(cfg.get("jwks_uri") or "")
    async with httpx.AsyncClient(timeout=10) as client:
        if not uri:
            uri = str((await client.get(p.discovery_url())).json().get("jwks_uri") or "")
        if not uri.startswith("https://"):
            raise HTTPException(status_code=401, detail="the provider publishes no https key set")
        return list(((await client.get(uri)).json() or {}).get("keys") or [])


async def _key_for(p: Any, cfg: Mapping[str, Any], kid: Optional[str]) -> Mapping[str, Any]:
    inline = cfg.get("jwks")
    if isinstance(inline, Mapping):
        keys = list(inline.get("keys") or [])
    else:
        with _lock:
            at, keys = _keys.get(p.issuer, (0.0, []))
        if not any(k.get("kid") == kid for k in keys) and time.monotonic() - at > _REFETCH_S:
            try:
                keys = await _fetch_keys(p, cfg)
            except HTTPException:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("id-jag: keys for %s not fetched: %s", p.issuer, exc)
                raise HTTPException(status_code=503, detail="the provider's keys are unreachable")
            with _lock:
                _keys[p.issuer] = (time.monotonic(), keys)
    for k in keys:
        if kid is None or k.get("kid") == kid:
            return k
    raise HTTPException(status_code=401, detail="the assertion is signed by no key the provider "
                        "publishes")


def _client_of(claims: Mapping[str, Any]) -> str:
    for k in ("client_id", "azp"):
        if claims.get(k):
            return str(claims[k])
    return ""


def allows(rules: List[Mapping[str, Any]], client: str, person_id: str,
           groups: Tuple[str, ...]) -> bool:
    """Does a rule of ``rules`` allow ``client`` for this person?"""
    for rule in rules or []:
        if str(rule.get("client_id") or "") != client:
            continue
        people = [str(p) for p in rule.get("people") or []]
        if "*" in people or person_id in people:
            return True
        if set(str(g) for g in rule.get("groups") or []) & set(groups):
            return True
    return False


async def verify(assertion: str) -> Tuple[Any, Mapping[str, Any], Dict[str, Any]]:
    """The provider, its block and the verified claims of an ID-JAG addressed to Origin, or 401."""
    from jose import jwt as _jwt
    try:
        header = _jwt.get_unverified_header(assertion)
        iss = str(_jwt.get_unverified_claims(assertion).get("iss") or "")
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=401, detail="the assertion is not a signed JWT")
    if str(header.get("typ") or "").lower() != TYP:
        raise HTTPException(status_code=401, detail=f"the assertion's typ is not {TYP}")
    blocks = _blocks()
    if iss not in blocks:
        raise HTTPException(status_code=401, detail="the assertion's issuer is not one this "
                            "authority trusts")
    p, cfg = blocks[iss]
    key = await _key_for(p, cfg, header.get("kid"))
    try:
        claims = p.decode(assertion, key, audience=config.AUTHORITY_ISSUER, verify_aud=True)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=401, detail=f"the assertion does not verify: "
                            f"{type(exc).__name__}")
    return p, cfg, dict(claims)


async def exchange(db: Session, assertion: Optional[str]) -> dict:
    """The token response for an ID-JAG: Origin's delegation for the person it names, acted by the
    client it was issued to, when the issuer's policy allows that client for that person."""
    from origin.models.key_custody import DelegationRecord
    from origin.services import auth_service, key_shares, person_service

    p, cfg, claims = await verify(assertion or "")
    who = p.principal(claims)
    client = _client_of(claims)
    if who is None or not client:
        raise HTTPException(status_code=400, detail="the assertion names no subject or no client")
    if who.kind != "person":
        raise HTTPException(status_code=403, detail="an assertion acts for a person")
    expires = float(claims.get("exp") or 0)
    ttl = min(MAX_TTL, int(expires - datetime.now(timezone.utc).timestamp()))
    if ttl < 1:
        raise HTTPException(status_code=401, detail="the assertion is about to expire")
    name = str(cfg.get("name") or cfg.get("provider") or "oidc")
    person = person_service.get_user_by_oidc_identity(db, name, who.subject)
    if person is None:
        raise HTTPException(status_code=403, detail="no person here holds this provider identity; "
                            "they sign in through the provider once, or are provisioned")
    auth_service.refuse_if_deactivated(person)
    if not allows(list(cfg.get("allow") or []), client, str(person.id), who.groups):
        raise HTTPException(status_code=403, detail="the admin's policy does not allow this client "
                            "for this person")
    jti = claims.get("jti")
    if (not isinstance(jti, str) or not jti or not key_shares.spend_token(
            db, f"id-jag:{p.issuer}:{jti}", datetime.fromtimestamp(expires, timezone.utc))):
        raise HTTPException(status_code=401, detail="the assertion has no jti or was already used")
    mine = secrets.token_hex(16)
    actor = f"{name}:{client}"
    token = auth_service.issue_delegation_token(actor, str(person.id), ttl, jti=mine)
    db.add(DelegationRecord(jti=mine, subject=str(person.id),
                            audience=auth_service.SERVER_DELEGATION_AUDIENCE, signer="",
                            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl)))
    db.commit()
    logger.info("id-jag: %s for person %s, actor %s", p.issuer, person.id, actor)
    return {"access_token": token, "issued_token_type": ACCESS_TOKEN, "token_type": "Bearer",
            "expires_in": ttl}


__all__ = ["GRANT", "MAX_TTL", "TYP", "allows", "exchange", "verify"]
