"""Agience agents and personas kept in step with the identity provider's agent directory.

Crystal sees an agent or persona made, changed or removed on Mantle's change feed and asks Origin
to apply it (`POST /internal/agent-directory`). Origin holds the provider's configuration, so it
puts the agent in the provider's directory (prism's `AgentDirectory`), owned by the subject the
person's identity at that provider carries, or removes it, found by its artifact id. A node with
no directory in use does nothing.
"""
from __future__ import annotations

import logging
import uuid
from typing import Any, Mapping, Optional

import httpx
from prism.trust.identity import AgentDirectory, AgentRecord, ProviderError, provider_for

logger = logging.getLogger(__name__)

_directory: Optional[AgentDirectory] = None
_provider: str = ""


def use(directory: Optional[AgentDirectory], provider: str = "") -> None:
    """The directory changes go to, and the provider name a person's identity there is kept under
    (`PersonIdentity.provider`). None turns the directory off."""
    global _directory, _provider
    _directory, _provider = directory, provider


def _send(method: str, url: str, *, headers: Optional[Mapping[str, str]] = None,
          json: Any = None):
    """prism's `Transport`: one request to the provider, its JSON body parsed."""
    r = httpx.request(method, url, headers=dict(headers or {}), json=json, timeout=10.0)
    return r.status_code, (r.json() if r.content else None)


def _post_form(url: str, fields: Mapping[str, str]):
    """prism's `FormPost`: one form-encoded request to the provider's token endpoint."""
    r = httpx.post(url, data=dict(fields), headers={"Accept": "application/json"}, timeout=10.0)
    return r.status_code, (r.json() if r.content else None)


def from_config() -> None:
    """Use the `auth.idp` provider's agent directory, reached as the directory client
    (`auth.idp.directory_client_id`), which proves itself with its key (`auth.idp.directory_key`).
    A node with no provider, no directory client, or a provider with no directory uses none."""
    from cryptography.hazmat.primitives import serialization
    from prism.trust.identity.agent_credentials import ClientCredentials

    from origin import config
    from origin.services.oidc_providers import idp_block

    block = idp_block()
    client_id = (getattr(config, "IDP_DIRECTORY_CLIENT_ID", None) or "").strip()
    key_pem = getattr(config, "IDP_DIRECTORY_KEY", None) or ""
    if block is None or not client_id or not key_pem:
        use(None)
        return
    try:
        provider = provider_for(block)
        grant = provider.directory_grant()
        if grant is None:
            use(None)
            return
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
        token = ClientCredentials(_post_form, grant[0], client_id, key, grant[1])
        use(provider.directory(_send, token=token), provider=block["provider"])
    except (ProviderError, ValueError, TypeError) as exc:
        logger.warning("Agent directory not in use: %s", exc)
        use(None)


def owner_subject(db, person_id: str, provider: str) -> Optional[str]:
    """The person's subject at `provider`, or None when they have no identity there."""
    from origin.models.person_identity import PersonIdentity

    try:
        pid = uuid.UUID(str(person_id))
    except ValueError:
        return None
    row = (db.query(PersonIdentity)
           .filter(PersonIdentity.person_id == pid, PersonIdentity.provider == provider)
           .first())
    return row.subject if row is not None else None


class NoOwner(LookupError):
    """The agent's owner has no identity at the provider, so the directory cannot own it to them."""


def apply(db, change: str, ref: str, *, name: str = "", kind: str = "agent",
          owner: str = "") -> Optional[str]:
    """Apply one change to the directory; the provider's id for the agent, or None when no
    directory is in use or a removed agent was not kept."""
    d = _directory
    if d is None:
        return None
    if change == "removed":
        aid = d.find(ref)
        if aid:
            d.remove_agent(aid)
        return aid
    subject = owner_subject(db, owner, _provider)
    if not subject:
        raise NoOwner("the agent's owner has no identity at the provider")
    return d.put_agent(AgentRecord(ref=ref, name=name or ref, owner_subject=subject, kind=kind))
