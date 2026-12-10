"""Who signs people in on this node: Origin itself, or one upstream identity provider.

The node setting `auth.identity_provider` (env `IDENTITY_PROVIDER`) is `origin` (the default), `oidc`
(the custom OIDC provider, `auth.oidc.*`) or the name of a registered provider (the kind of the
`auth.idp.*` provider, `entra`, `google`, `auth0`). With any value but `origin`, Origin's own sign-in is off: no password, one-time
code or passkey sign-in or registration, and the sign-in pages offer that one provider only. Origin's
authority (the ledger, key custody, use verdicts) stays on for the people that provider signs in.

A value naming a provider that is not registered (its client id or redirect is missing) leaves the
node with no way to sign in rather than falling back to local sign-in: an operator who turned local
sign-in off did not ask for it back because a provider's configuration is incomplete.
"""
from __future__ import annotations

from typing import Optional

from origin import config
from origin.services.oidc_providers import REGISTERED_PROVIDERS

ORIGIN = "origin"

#: The local sign-in routes refused while an upstream provider signs people in: exact paths, and
#: prefixes that cover every route under them.
LOCAL_PATHS = frozenset({
    "/auth/authorize/otp/request",
    "/auth/authorize/otp/verify",
    "/auth/authorize/password",
    "/auth/authorize/register",
    "/auth/register",
})
LOCAL_PREFIXES = ("/auth/password/", "/auth/passkey/", "/auth/otp/")

REFUSED_DETAIL = "This node signs people in through its identity provider only."


def setting() -> str:
    return (getattr(config, "IDENTITY_PROVIDER", None) or ORIGIN).strip().lower() or ORIGIN


def external_provider() -> Optional[str]:
    """The registered-provider name that signs people in, or None when Origin does."""
    value = setting()
    if value == ORIGIN:
        return None
    if value == "oidc":
        return (getattr(config, "CUSTOM_OIDC_NAME", None) or "oidc").strip()
    return value


def local_sign_in() -> bool:
    return external_provider() is None


def offered_providers() -> dict[str, dict]:
    """The registered providers a person may sign in through on this node."""
    ext = external_provider()
    if ext is None:
        return dict(REGISTERED_PROVIDERS)
    return {name: meta for name, meta in REGISTERED_PROVIDERS.items() if name == ext}


def refuses(path: str) -> bool:
    """True when `path` is a local sign-in route and this node has local sign-in off."""
    if local_sign_in():
        return False
    return path in LOCAL_PATHS or path.startswith(LOCAL_PREFIXES)
