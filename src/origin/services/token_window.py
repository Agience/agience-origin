"""The one time check on a short-lived signed token: issued now, not over, and short.

Every place Origin bounds a token's lifetime asks `short_lived`, so a token signed ahead of time
(an `iat` in the future) is refused everywhere alike, not only where someone remembered to check.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

#: How far ahead of Origin's clock a token's `iat` may be.
SKEW = 30


def short_lived(claims: dict, max_ttl: float, now: Optional[float] = None) -> bool:
    """Does the token carry numeric `iat` and `exp`, with `iat` no more than `SKEW` seconds ahead
    of the clock, `exp` not yet passed, and at most `max_ttl` seconds from `iat` to `exp` and from
    now to `exp`?"""
    iat, exp = claims.get("iat"), claims.get("exp")
    if (not isinstance(iat, (int, float)) or not isinstance(exp, (int, float))
            or isinstance(iat, bool) or isinstance(exp, bool)):
        return False
    if now is None:
        now = datetime.now(timezone.utc).timestamp()
    return iat <= now + SKEW and now < exp and exp - iat <= max_ttl and exp <= now + max_ttl
