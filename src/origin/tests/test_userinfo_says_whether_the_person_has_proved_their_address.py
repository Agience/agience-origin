"""The person's own userinfo says whether they have proved their address: invites sent to an address
reach its holder only once it is proved, so the app offers to send the link until then."""
from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from origin.routers.auth_router import _person_to_dict


def _person(verified: bool):
    now = datetime.now(timezone.utc)
    return SimpleNamespace(id="p-1", email="pat@example.invalid", name="Pat", username="pat",
                           picture=None, preferences={}, password_hash="h", email_verified=verified,
                           created_time=now, modified_time=now)


def test_userinfo_carries_email_verified_as_stored():
    assert _person_to_dict(_person(False))["email_verified"] is False
    assert _person_to_dict(_person(True))["email_verified"] is True
