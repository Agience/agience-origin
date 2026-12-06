"""Origin's log carries an address's tag (`auth_service.log_tag`), never the address: a sign-in
through the authorization-code flow, a refused one, and a mail that could not be sent each leave no
address in any record.

Imports are function-local: `origin_app` reloads `origin.config`, so a module-level import would
bind to a module the running app no longer reads.
"""

from __future__ import annotations

import asyncio
import logging

import pytest

from origin.tests.test_a_code_goes_only_where_it_is_configured import (  # noqa: F401 — fixtures
    _exchange, _seed, db_client, production,
)

ADDRESS = "a@example.test"


def _records_naming(caplog, address):
    return [r for r in caplog.records if address in r.getMessage().lower()]


def test_a_sign_in_by_authorization_code_logs_no_address(db_client, production, caplog):
    import origin.routers.auth_router as ar
    from origin.services.auth_service import log_tag

    caplog.set_level(logging.DEBUG)
    assert _exchange(db_client, _seed(ar)).status_code == 200
    assert caplog.records, "the sign-in logged nothing, so this proves nothing"
    assert _records_naming(caplog, ADDRESS) == []
    assert any(log_tag(ADDRESS) in r.getMessage() for r in caplog.records)


def test_a_refused_sign_in_logs_no_address(db_client, production, caplog, monkeypatch):
    import origin.routers.auth_router as ar
    from origin.services import person_service

    monkeypatch.setattr(person_service, "is_person_allowed", lambda *_a, **_k: False)
    caplog.set_level(logging.DEBUG)
    assert _exchange(db_client, _seed(ar)).status_code == 403
    assert any("Login denied" in r.getMessage() for r in caplog.records)
    assert _records_naming(caplog, ADDRESS) == []


@pytest.mark.parametrize("provider", ["", "nowhere"])
def test_a_mail_not_sent_logs_no_address(origin_app, caplog, monkeypatch, provider):
    from origin.services import email_service

    monkeypatch.setattr(email_service, "_get_provider_config", lambda: {"provider": provider})
    monkeypatch.setattr(email_service, "refuse_a_real_provider_under_test", lambda p: None)
    caplog.set_level(logging.DEBUG)
    assert asyncio.run(email_service.send_email(ADDRESS, "s", "<p>b</p>")) is False
    assert caplog.records
    assert _records_naming(caplog, ADDRESS) == []
