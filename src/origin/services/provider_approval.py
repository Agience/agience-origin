"""A person's approval of one action at their identity provider, by OpenID CIBA.

When the node's identity provider offers CIBA (`prism.trust.identity.ciba`) and the person holds an
identity there, a step-up (`services.person_step_up`) is this approval: Origin asks the provider to
have the person approve the action, named in the binding message and the request's details, on
their own device. The action waits for the answer: an approval proves the step-up, with the
approved token's `acr` and `auth_time` recorded as its proof; a denial or a time-out leaves it
refused, and the action is not taken.

A person's asks are capped (`LIMIT` in `WINDOW_MINUTES`), so a client cannot push request after
request at them until they approve one by mistake. Origin reaches the provider as its own sign-in
client (`auth.idp.client_id` and secret); a node with no provider, or one that offers no CIBA,
uses none, and the step-up is the passkey or re-sign-in it was.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

import httpx
from fastapi import HTTPException
from prism.trust.identity import ProviderError, provider_for
from prism.trust.identity.ciba import (APPROVED, DENIED, PENDING, Backchannel, Pending, StepUpError,
                                       StepUpRequest)

logger = logging.getLogger(__name__)

#: How many approvals a person may be asked for in `WINDOW_MINUTES`.
LIMIT = 5
WINDOW_MINUTES = 10
#: The longest binding message sent: providers show a short line on the device.
BINDING_CHARS = 64
#: Marks a step-up ticket as a provider approval; the rest of its `verifier` is the request id.
PREFIX = "ciba:"

_channel: Optional[Backchannel] = None
_provider: str = ""


def use(channel: Optional[Backchannel], provider: str = "") -> None:
    """The backchannel approvals are asked on, and the provider name a person's identity there is
    kept under (`PersonIdentity.provider`). None turns provider approval off."""
    global _channel, _provider
    _channel, _provider = channel, provider


def _post_form(url: str, form: Mapping[str, str], *, headers: Optional[Mapping[str, str]] = None):
    """prism's `FormTransport`: one form-encoded POST to the provider."""
    r = httpx.post(url, data=dict(form), headers={"Accept": "application/json", **dict(headers or {})},
                   timeout=10.0)
    return r.status_code, (r.json() if r.content else None)


def from_config() -> None:
    """Ask the `auth.idp` provider for approvals when it offers CIBA, as Origin's sign-in client."""
    from origin import config
    from origin.services.oidc_providers import idp_block

    block = idp_block()
    client_id = (getattr(config, "IDP_CLIENT_ID", None) or "").strip()
    secret = (getattr(config, "IDP_CLIENT_SECRET", None) or "").strip()
    if block is None or not client_id or not secret:
        use(None)
        return
    try:
        channel = provider_for(block).backchannel(
            _post_form, lambda _endpoint: {"client_id": client_id, "client_secret": secret})
    except (ProviderError, ValueError, TypeError) as exc:
        logger.warning("Provider approval not in use: %s", exc)
        channel = None
    use(channel, provider=block["provider"] if channel else "")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def login_hint(db, person_id: str) -> Optional[str]:
    """The person's subject at the approving provider, or None when approval is off or they hold
    no identity there."""
    if _channel is None or not _provider:
        return None
    from origin.services.agent_directory import owner_subject

    return owner_subject(db, person_id, _provider)


def offered(db, person_id: str) -> bool:
    """Whether this person's step-ups are approvals at their provider."""
    return login_hint(db, person_id) is not None


def ask(db, person_id: str, action: str, details: Mapping[str, Any]) -> Pending:
    """Ask the provider to have the person approve `action`. Refused past the person's cap (429)
    or when the provider refuses the request (502)."""
    from origin.models.person_step_up import PersonStepUp

    hint = login_hint(db, person_id)
    if hint is None:
        raise HTTPException(status_code=400, detail="this node's identity provider takes no approvals for you")
    since = _now() - timedelta(minutes=WINDOW_MINUTES)
    asked = (db.query(PersonStepUp)
             .filter(PersonStepUp.person_id == str(person_id), PersonStepUp.verifier.like(PREFIX + "%"),
                     PersonStepUp.created_time >= since).count())
    if asked >= LIMIT:
        raise HTTPException(status_code=429, detail=f"you were asked to approve {asked} actions in the last "
                            f"{WINDOW_MINUTES} minutes; wait before asking again")
    message = action if len(action) <= BINDING_CHARS else action[:BINDING_CHARS - 1] + "…"
    try:
        return _channel.request(StepUpRequest(
            login_hint=hint, binding_message=message,
            authorization_details=[{"type": "agience_action", "action": action, **dict(details)}]))
    except StepUpError as exc:
        logger.warning("provider approval refused for %s: %s", person_id, exc)
        raise HTTPException(status_code=502, detail="your identity provider did not take the request "
                            "for approval")


def settle(auth_req_id: str, expires_at: datetime) -> dict:
    """Poll the provider once for the request: the approval's proof (`acr`, `auth_time`), or 403
    for a denial or a time-out, or 409 while the person has not answered."""
    if _channel is None:
        raise HTTPException(status_code=403, detail="provider approval is off on this node")
    try:
        out = _channel.poll(Pending(auth_req_id, expires_at.timestamp()))
    except StepUpError as exc:
        logger.warning("provider approval poll refused: %s", exc)
        raise HTTPException(status_code=403, detail="your identity provider refused the approval")
    if out.state == PENDING:
        raise HTTPException(status_code=409, detail="waiting for your approval on your device")
    if out.state == DENIED:
        raise HTTPException(status_code=403, detail="you denied the approval; nothing was done")
    if out.state != APPROVED:
        raise HTTPException(status_code=403, detail="the approval timed out; nothing was done")
    claims = dict(out.tokens.get("id_token_claims") or {}) or _claims_of(out.tokens)
    auth_time = claims.get("auth_time")
    return {"acr": str(claims.get("acr") or ""),
            "auth_time": datetime.fromtimestamp(int(auth_time), timezone.utc) if auth_time else _now()}


def _claims_of(tokens: Mapping[str, Any]) -> dict:
    """The claims of the approval's ID token, read without its signature: they are recorded as the
    step-up's proof, not trusted for access, and came over Origin's own back channel to the provider."""
    from jose import jwt

    token = tokens.get("id_token")
    if not token:
        return {}
    try:
        return dict(jwt.get_unverified_claims(token))
    except Exception:  # noqa: BLE001 — a token that does not parse carries no proof
        return {}
