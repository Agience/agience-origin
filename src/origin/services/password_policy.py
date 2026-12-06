"""The password policy, read in one place: whether password auth is on, and the shortest password
it takes. Every route that takes or sets a password reads it here, so a setting applies on all of
them."""
from __future__ import annotations

from fastapi import HTTPException

from origin.services.platform_settings_service import settings as platform_settings


def enabled() -> bool:
    """Whether this node takes passwords (`auth.password.enabled`)."""
    return platform_settings.get_bool("auth.password.enabled", True)


def min_length() -> int:
    """The shortest password this node takes (`auth.password.min_length`)."""
    return platform_settings.get_int("auth.password.min_length", 12)


def password_auth_on() -> None:
    """A route dependency: 404 while password auth is off, so a disabled method is not reachable
    through any URL."""
    if not enabled():
        raise HTTPException(status_code=404, detail="Password auth is disabled")


def require_password_policy(password: str, *, status_code: int = 400) -> None:
    """Refuses a password shorter than the policy's minimum."""
    least = min_length()
    if len(password or "") < least:
        raise HTTPException(status_code=status_code,
                            detail=f"Password must be at least {least} characters")
