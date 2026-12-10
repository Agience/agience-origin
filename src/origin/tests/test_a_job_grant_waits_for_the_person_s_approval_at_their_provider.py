"""Where the node's identity provider takes approvals (OpenID CIBA) and the person holds an identity
there, a job grant (what a timer is armed on) waits for the person's approval on their own device
(`services.provider_approval`), run here against a fake issuer through prism's provider contract:

* it is made only after they approve, and the approved token's `acr` and `auth_time` are kept as
  the step-up's proof;
* a denial or a time-out leaves it not made;
* asks past the person's cap are refused.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from origin.tests import authority_fixtures as af
from origin.tests import operator_console_fixtures as oc
from origin.tests import test_a_key_share_is_released_only_to_mantle as _shares
from origin.tests.test_background_work_runs_on_a_job_grant import _root

custody_client = _shares.custody_client
PATH = "/auth/me/job-grants"
SUBJECT = "person@example.invalid"


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc).timestamp()

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def issuer():
    from prism.trust.identity.ciba import Backchannel
    from prism.trust.identity.ciba_memory import MemoryCibaIssuer

    from origin.services import provider_approval

    clock = Clock()
    fake = MemoryCibaIssuer(people=(SUBJECT,), clock=clock, expires_in=120)
    provider_approval.use(Backchannel(fake.AUTH, fake.TOKEN, fake, fake.client_auth, clock=clock), "fake-idp")
    fake.clock = clock
    yield fake
    provider_approval.use(None)


def _person(c, name="alice"):
    """A person signed in at Origin's own page, holding an identity at the approving provider."""
    from origin.db import person_identities as db_identities
    from origin.db.session import SessionLocal

    who = af.person(name, email=f"{name}@team.test")
    _root(c, who, who[0])
    with SessionLocal() as db:
        db_identities.add(db, person_id=who[0], method="oidc", provider="fake-idp", subject=SUBJECT,
                          verified=True)
        db.commit()
    oc.origin_page_session(c, who[0])
    return who


def _body():
    return json.dumps({"job": "platform.reindex",
                       "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()}).encode()


def _ask(c, who, raw):
    # The job grant's own body goes with the ask, so the approval names the grant.
    return c.post("/auth/me/step-up-options", json={"method": "POST", "path": PATH, "body": raw.decode()},
                  headers={"Authorization": f"Bearer {who[1]}"})


def _grant(c, who, raw, ticket=None):
    headers = {"Authorization": f"Bearer {who[1]}", "Content-Type": "application/json"}
    if ticket:
        headers["X-Step-Up"] = f"approval:{ticket}"
    return c.post(PATH, content=raw, headers=headers)


def _mine(c, who):
    return c.get(PATH, headers={"Authorization": f"Bearer {who[1]}"}).json()["job_grants"]


def _held(fake):
    return list(fake.requests.values())[-1]


def test_the_job_grant_is_made_only_after_the_person_approves(custody_client, issuer):
    from origin.db.session import SessionLocal
    from origin.models.person_step_up import PersonStepUp

    c = custody_client
    alice = _person(c)
    raw = _body()
    # The session alone no longer makes it: the provider takes approvals for this person.
    assert _grant(c, alice, raw).status_code == 403
    opts = _ask(c, alice, raw)
    assert opts.status_code == 200, opts.text
    assert opts.json()["kind"] == "approval"
    held = _held(issuer)
    assert held.login_hint == SUBJECT and held.form["binding_message"]
    # Not answered yet: it waits, and nothing is made.
    waiting = _grant(c, alice, raw, opts.json()["ticket"])
    assert waiting.status_code == 409, waiting.text
    assert _mine(c, alice) == []
    issuer.approve(held.auth_req_id, acr="urn:example:step-up")
    made = _grant(c, alice, raw, opts.json()["ticket"])
    assert made.status_code == 200, made.text
    assert [g["grant_id"] for g in _mine(c, alice)] == [made.json()["grant_id"]]
    with SessionLocal() as db:
        row = db.get(PersonStepUp, opts.json()["ticket"])
        assert row.proof_acr == "urn:example:step-up" and row.proof_auth_time is not None
        assert row.spent_time is not None
    # The ticket is spent: it makes nothing a second time.
    assert _grant(c, alice, raw, opts.json()["ticket"]).status_code == 403


def test_a_denial_leaves_it_not_made(custody_client, issuer):
    c = custody_client
    alice = _person(c)
    raw = _body()
    ticket = _ask(c, alice, raw).json()["ticket"]
    issuer.deny(_held(issuer).auth_req_id)
    r = _grant(c, alice, raw, ticket)
    assert r.status_code == 403 and "denied" in r.text
    assert _mine(c, alice) == []


def test_a_time_out_leaves_it_not_made(custody_client, issuer):
    c = custody_client
    alice = _person(c)
    raw = _body()
    ticket = _ask(c, alice, raw).json()["ticket"]
    issuer.clock.now += 121
    r = _grant(c, alice, raw, ticket)
    assert r.status_code == 403 and "timed out" in r.text
    assert _mine(c, alice) == []


def test_an_approval_is_for_its_own_request_only(custody_client, issuer):
    c = custody_client
    alice = _person(c)
    ticket = _ask(c, alice, _body()).json()["ticket"]
    issuer.approve(_held(issuer).auth_req_id)
    other = json.dumps({"job": "platform.export",
                        "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()}).encode()
    assert _grant(c, alice, other, ticket).status_code == 403
    assert _mine(c, alice) == []


def test_asks_past_the_person_s_cap_are_refused(custody_client, issuer):
    from origin.services import provider_approval

    c = custody_client
    alice = _person(c)
    raw = _body()
    for _ in range(provider_approval.LIMIT):
        assert _ask(c, alice, raw).status_code == 200
    refused = _ask(c, alice, raw)
    assert refused.status_code == 429, refused.text
    assert len(issuer.requests) == provider_approval.LIMIT


def test_a_person_with_no_identity_at_the_provider_steps_up_as_before(custody_client, issuer):
    c = custody_client
    bob = af.person("bob", email="bob@team.test")
    _root(c, bob, bob[0])
    oc.origin_page_session(c, bob[0])
    r = c.post(PATH, content=_body(), headers={"Authorization": f"Bearer {bob[1]}",
                                               "Content-Type": "application/json"})
    assert r.status_code == 200, r.text
    assert issuer.requests == {}
