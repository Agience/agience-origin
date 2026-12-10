"""One function builds the verification mail (`auth_router._verification_mail`): the address and
link to deliver, or None. Queueing it and sending it inline differ only in how they deliver it, so
the allowance, the mail budget and the connection release hold alike for both.

Imports are function-local: `origin_app` reloads `origin.config`, so a module-level import would
bind to a module the running app no longer reads.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

ADDRESS = "a@example.test"


@pytest.fixture
def mail(origin_app, monkeypatch):
    """`auth_router` with its allowance, link and release stood in; `released` counts releases and
    `sent` holds what was delivered."""
    import origin.routers.auth_router as ar

    state = SimpleNamespace(admitted=True, released=0, sent=[], ar=ar)
    monkeypatch.setattr(ar.signup_guard, "verification_mail_admitted", lambda *a, **k: state.admitted)
    monkeypatch.setattr(ar, "_verification_url", lambda user, nonce="": "https://facet.test/verify?n=" + nonce)
    monkeypatch.setattr(ar, "_release_db", lambda db: setattr(state, "released", state.released + 1))

    async def send(email, url, context=None):
        state.sent.append((email, url))

    monkeypatch.setattr(ar.email_service, "send_email_verification", send)
    return state


def _user(email=ADDRESS):
    return SimpleNamespace(email=email, created_time=None)


def test_an_admitted_mail_is_its_address_and_link_and_the_connection_is_released(mail):
    assert mail.ar._verification_mail(_user(), "n1", db=object()) == (ADDRESS, "https://facet.test/verify?n=n1")
    assert mail.released == 1


def test_a_held_mail_is_none_and_the_connection_is_still_released(mail):
    mail.admitted = False
    assert mail.ar._verification_mail(_user(), db=object()) is None
    assert mail.released == 1


def test_an_account_with_no_address_has_no_mail_and_keeps_its_connection(mail):
    assert mail.ar._verification_mail(_user(email=None), db=object()) is None
    assert mail.released == 0


def test_queue_and_send_deliver_the_same_mail(mail):
    class Tasks:
        def __init__(self):
            self.added = []

        def add_task(self, fn, *args):
            self.added.append(args[:2])

    tasks = Tasks()
    assert mail.ar._queue_verification_email(tasks, _user(), "n1") == ADDRESS
    asyncio.run(mail.ar._send_verification_email(_user(), "n1"))
    assert tasks.added == mail.sent == [(ADDRESS, "https://facet.test/verify?n=n1")]


def test_a_held_mail_is_neither_queued_nor_sent_and_queue_still_answers_the_address(mail):
    mail.admitted = False

    class Tasks:
        added: list = []

        def add_task(self, *a):
            self.added.append(a)

    assert mail.ar._queue_verification_email(Tasks(), _user()) == ADDRESS
    asyncio.run(mail.ar._send_verification_email(_user()))
    assert Tasks.added == [] and mail.sent == []
