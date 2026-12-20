"""An approval request is an approval artifact in the Inbox of each person who may decide it, and
the decision made there is the one the asking agent spends.

- Filing a request puts a pending approval in the Inbox of the person who holds update on the
  request's resource, written as theirs, naming what is asked and them as its grantor; a reader of
  the resource gets none.
- The approver sets its state to approved: an edit Mantle signs and stamps as theirs. Reading the
  request back records that decision; the asking agent reads the note and spends it once.
- An approval set by anyone but the person whose Inbox holds it is not a decision.
- A decision made on Origin's page is written onto the decider's own artifact.
"""
from __future__ import annotations

import json

import pytest

from origin.services import approval_artifacts
from origin.tests import test_an_admin_approves_on_origin_s_page as page

custody_client, approver, agent = page.custody_client, page.approver, page.agent
MANTLE = "https://mantle.test"


class _Resp:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body or {}

    def json(self):
        return self._body


class FakeMantle:
    """Mantle's artifacts as Origin reaches them: each write stamped with the person whose token
    made it, and `decided_by` set from that writer when the state is decided, as Mantle does."""

    def __init__(self):
        self.items, self.n = {}, 0

    def __call__(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    @staticmethod
    def _who(headers):
        from jose import jwt
        return jwt.get_unverified_claims(headers["Authorization"].split(" ", 1)[1])["sub"]

    def post(self, url, headers, json):
        self.n += 1
        aid = "art-%d" % self.n
        self.items[aid] = dict(json, id=aid, collection_id=json["container_id"], written_by=self._who(headers))
        return _Resp(201, {"id": aid})

    def get(self, url, headers):
        item = self.items.get(url.rsplit("/", 1)[1])
        return _Resp(200, item) if item else _Resp(404)

    def patch(self, url, headers, json):
        item = self.items[url.rsplit("/", 1)[1]]
        ctx = __import__("json").loads(json["context"])
        if ctx.get("state") in ("approved", "declined"):
            ctx.update(decided_by=self._who(headers), decided_at="2026-12-17T20:00:00Z")
        item["context"] = __import__("json").dumps(ctx)
        return _Resp(200, item)

    def decide(self, aid, state, as_person):
        """The person's own edit in the app: Mantle stamps them as its decider."""
        from origin.services import auth_service
        from origin.db.session import SessionLocal
        from origin.services import agent_sessions
        with SessionLocal() as db:
            token = auth_service.issue_mantle_token(agent_sessions._person(db, as_person), client_id="agience-client")
        ctx = {**json.loads(self.items[aid]["context"]), "state": state}
        self.patch("/" + aid, {"Authorization": "Bearer " + token}, {"context": json.dumps(ctx)})


@pytest.fixture
def mantle(monkeypatch):
    from origin import config
    fake = FakeMantle()
    monkeypatch.setattr(config, "MANTLE_URI", MANTLE)
    monkeypatch.setattr(approval_artifacts, "_client", fake)
    return fake


def _mine(mantle, person):
    return [a for a in mantle.items.values() if a["collection_id"] == approval_artifacts.inbox_id(person)]


def test_the_request_is_an_approval_in_the_approver_s_inbox_naming_what_is_asked(custody_client, approver, agent, mantle):
    filed = page._release(custody_client, agent)
    got = _mine(mantle, approver[0])
    assert len(got) == 1 and not _mine(mantle, agent[0])
    art = got[0]
    ctx, body = json.loads(art["context"]), json.loads(art["content"])
    assert art["content_type"] == approval_artifacts.APPROVAL_TYPE and art["written_by"] == approver[0]
    assert ctx["state"] == "pending" and ctx["grantor"] == approver[0] and ctx["request"] == filed["id"]
    assert ctx["title"].startswith("Release 2026.11.15")
    assert body["kind"] == "release" and body["fields"] == page.RELEASE and body["digest"] == filed["digest"]


def test_the_approver_s_own_edit_is_the_decision_the_agent_reads_back_and_spends_once(custody_client, approver, agent, mantle):
    c = custody_client
    filed = page._release(c, agent)
    pending = c.get(f"/notes/requests/{filed['id']}", headers={"Authorization": f"Bearer {agent[1]}"}).json()
    assert pending["state"] == "pending" and "note" not in pending
    mantle.decide(_mine(mantle, approver[0])[0]["id"], "approved", approver[0])
    got = c.get(f"/notes/requests/{filed['id']}", headers={"Authorization": f"Bearer {agent[1]}"}).json()
    assert got["state"] == "approved" and got["note"]
    from jose import jwt
    claims = jwt.get_unverified_claims(got["note"])
    assert claims["sub"] == approver[0] and claims["amr"] == [approval_artifacts.SIGNED_EDIT]
    assert c.post("/notes/spend", json={"note": got["note"], "action": filed["digest"]}).status_code == 200
    assert c.post("/notes/spend", json={"note": got["note"], "action": filed["digest"]}).status_code != 200


def test_an_approval_set_by_another_is_no_decision(custody_client, approver, agent, mantle):
    c = custody_client
    filed = page._release(c, agent)
    mantle.decide(_mine(mantle, approver[0])[0]["id"], "approved", agent[0])
    got = c.get(f"/notes/requests/{filed['id']}", headers={"Authorization": f"Bearer {agent[1]}"}).json()
    assert got["state"] == "pending" and "note" not in got


def test_a_decision_on_origin_s_page_is_written_onto_the_decider_s_artifact(custody_client, approver, agent, mantle):
    c = custody_client
    filed = page._release(c, agent)
    page._session(c, approver[0])
    r = page._decide(c, page._open(c, filed["id"]))
    assert r.status_code == 200, r.text
    ctx = json.loads(_mine(mantle, approver[0])[0]["context"])
    assert ctx["state"] == "approved" and ctx["decided_by"] == approver[0] and ctx["request"] == filed["id"]
