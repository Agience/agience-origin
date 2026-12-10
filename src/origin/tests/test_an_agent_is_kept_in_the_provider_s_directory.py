"""Making, changing and removing an Agience agent does the same in the identity provider's agent
directory, owned by its person (`POST /internal/agent-directory`, `services.agent_directory`).

Crystal asks from the change feed, signing as itself. The owner is the subject of the person's
identity at the provider. Removing finds the agent by its artifact id. No other caller may ask, an
owner with no identity there is refused 409, and a node with no directory in use answers 204.
"""
from __future__ import annotations

import uuid

import pytest
from prism.trust.identity.memory import MemoryDirectory

from origin.tests import authority_fixtures as af
from origin.tests.test_review21_crystal_reaches_only_its_own_routes import (  # noqa: F401
    CRYSTAL_KEY, _crystal, client)

PROVIDER = "corpid"


@pytest.fixture
def directory():
    from origin.services import agent_directory
    d = MemoryDirectory()
    agent_directory.use(d, PROVIDER)
    yield d
    agent_directory.use(None)


def _with_identity(person_id: str, subject: str) -> None:
    from origin.db.session import SessionLocal
    from origin.models.person_identity import PersonIdentity
    with SessionLocal() as db:
        db.add(PersonIdentity(person_id=uuid.UUID(person_id), method="oidc", provider=PROVIDER,
                              subject=subject))
        db.commit()


def _ask(client, **body):
    return client.post("/internal/agent-directory", headers=_crystal(), json=body)


def test_making_changing_and_removing_an_agent_does_the_same_in_the_directory(client, directory):
    alice = af.person("Alice")
    _with_identity(alice[0], "00u-alice")

    made = _ask(client, change="made", ref="art-1", name="Researcher", owner=alice[0])
    assert made.status_code == 200, made.text
    aid = made.json()["provider_agent_id"]
    assert directory.agents[aid].owner_subject == "00u-alice"
    assert directory.agents[aid].name == "Researcher"

    changed = _ask(client, change="changed", ref="art-1", name="Lead researcher", owner=alice[0])
    assert changed.json()["provider_agent_id"] == aid
    assert directory.agents[aid].name == "Lead researcher"

    removed = _ask(client, change="removed", ref="art-1")
    assert removed.status_code == 200 and directory.find("art-1") is None


def test_a_persona_is_kept_as_a_persona(client, directory):
    bob = af.person("Bob")
    _with_identity(bob[0], "00u-bob")
    r = _ask(client, change="made", ref="p-1", name="Astra", kind="persona", owner=bob[0])
    assert directory.agents[r.json()["provider_agent_id"]].kind == "persona"


def test_an_owner_with_no_identity_at_the_provider_is_refused(client, directory):
    carol = af.person("Carol")
    r = _ask(client, change="made", ref="art-2", name="Helper", owner=carol[0])
    assert r.status_code == 409 and directory.find("art-2") is None


def test_only_crystal_may_ask(client, directory):
    dave = af.person("Dave")
    r = client.post("/internal/agent-directory", json={"change": "removed", "ref": "art-1"},
                    headers={"Authorization": f"Bearer {dave[1]}"})
    assert r.status_code in (401, 403)


def test_no_directory_in_use_does_nothing(client):
    r = _ask(client, change="removed", ref="art-1")
    assert r.status_code == 204
