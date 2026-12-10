"""Origin as an OpenID Shared Signals receiver: a provider's session-revoked event ends the person's
sign-ins.

The `auth.idp` provider, when it offers `shared_signals`, pushes Security Event Tokens (RFC 8417,
delivered as RFC 8935 push) to `POST /ssf/events`. prism's `session_revoked` checks one against the
provider's keys and reads the subject whose session ended. Origin finds the person whose identity
at that provider has the subject and ends every sign-in of theirs (`sign_ins.end_all_sign_ins`),
the same path sign-out everywhere takes: their not-before bound moves, so a token or delegation
issued before it is refused here at once and at every peer at its next poll of
`/auth/not-before`.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

#: How long the provider's keys are kept before they are read again.
KEYS_TTL_SECONDS = 300.0

_keys_cache: Dict[str, Tuple[float, List[dict]]] = {}


class NotOffered(LookupError):
    """No provider is configured, or it offers no Shared Signals."""


def _fetch_json(url: str) -> Any:
    r = httpx.get(url, timeout=10.0)
    r.raise_for_status()
    return r.json()


def provider_keys(provider, fetch: Optional[Callable[[str], Any]] = None) -> List[dict]:
    """The provider's signing keys: its inline `jwks`, else its `jwks_uri`, else the one its
    discovery document names; kept for `KEYS_TTL_SECONDS`."""
    fetch = fetch or _fetch_json
    if provider.jwks:
        return list(provider.jwks.get("keys") or [])
    held = _keys_cache.get(provider.issuer)
    if held and time.monotonic() - held[0] < KEYS_TTL_SECONDS:
        return held[1]
    uri = provider.jwks_uri or (fetch(provider.discovery_url()) or {}).get("jwks_uri")
    keys = list(((fetch(uri) if uri else None) or {}).get("keys") or [])
    _keys_cache[provider.issuer] = (time.monotonic(), keys)
    return keys


def _key_for(token: str, keys: List[dict]) -> dict:
    from jose import jwt

    kid = jwt.get_unverified_header(token).get("kid")
    for k in keys:
        if kid is None or k.get("kid") == kid:
            return k
    raise ValueError("no provider key signs this event")


def configured_provider():
    """The `auth.idp` provider and its name, when it offers Shared Signals; else `NotOffered`."""
    from prism.trust.identity import Capability, ProviderError, provider_for

    from origin.services.oidc_providers import idp_block

    block = idp_block()
    if block is None:
        raise NotOffered("no identity provider is configured")
    try:
        provider = provider_for(block)
    except ProviderError as exc:
        raise NotOffered(str(exc)) from None
    if not provider.offers(Capability.SHARED_SIGNALS):
        raise NotOffered("the identity provider offers no shared signals")
    return provider, block["provider"]


def receive(db: Session, token: str) -> Optional[str]:
    """Act on one Security Event Token: when it says a person's session ended, end their sign-ins
    and return their id. An event for no one Origin knows, or of another kind, changes nothing.
    Raises `NotOffered`, or `ValueError` (and jose's errors) for a token that does not verify."""
    from origin.services.person_service import get_user_by_oidc_identity
    from origin.services.sign_ins import end_all_sign_ins

    provider, name = configured_provider()
    revoked = provider.session_revoked(token, _key_for(token, provider_keys(provider)))
    if revoked is None:
        return None
    person = get_user_by_oidc_identity(db, name, revoked.subject)
    if person is None:
        logger.info("Shared Signals: session revoked for a %s subject with no person here", name)
        return None
    end_all_sign_ins(db, str(person.id))
    logger.info("Shared Signals: %s ended person %s's session; their sign-ins are ended", name, person.id)
    return str(person.id)
