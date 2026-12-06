"""SCIM 2.0: an identity provider provisions people and groups into Origin, and deprovisioning ends
the person's access everywhere at once.

The user and group cases follow the flows a provider's SCIM test suite runs (list, filter, create,
read, conflict, not found, replace, PatchOp in the provider's forms, deactivate, delete). The
deprovision case checks what every peer reads: Origin's sign-in bounds, which Mantle and the
others poll every 15 s, end each token issued before the deprovision.
"""
from __future__ import annotations

import json
import time
import uuid

import bcrypt
from jose import jwt
import pytest
from fastapi.testclient import TestClient

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SECRET = "provider-secret-0123456789"


@pytest.fixture
def db_client(origin_app):
    with TestClient(origin_app) as c:
        from origin.db.base import Base
        from origin.db.session import get_engine
        from origin.services import scim

        Base.metadata.create_all(get_engine())
        scim.forget_verified()
        yield c
        scim.forget_verified()


def _person(email: str, **more) -> str:
    from origin.db import persons
    from origin.db.session import SessionLocal

    with SessionLocal() as db:
        p = persons.create(db, {"email": email, "name": "Someone", "email_verified": True, **more})
        db.commit()
        return str(p.id)


def _credential(client_id: str, scopes=("scim",), active: bool = True) -> dict:
    from origin.db import server_credentials
    from origin.db.session import SessionLocal

    owner = _person(f"owner-{client_id}@example.com")
    with SessionLocal() as db:
        server_credentials.create(db, {
            "client_id": client_id, "name": client_id, "authority": "test", "host_id": uuid.uuid4(),
            "server_id": uuid.uuid4(), "user_id": uuid.UUID(owner), "scopes": list(scopes),
            "resource_filters": {}, "is_active": active,
            "secret_hash": bcrypt.hashpw(SECRET.encode(), bcrypt.gensalt(4)).decode(),
        })
        db.commit()
    return {"Authorization": f"Bearer {client_id}:{SECRET}"}


def _user(user_name="ada@example.com", **more) -> dict:
    return {"schemas": [USER], "userName": user_name, "active": True,
            "name": {"givenName": "Ada", "familyName": "Lovelace"},
            "emails": [{"value": user_name, "primary": True, "type": "work"}], **more}


def _patch(*ops) -> dict:
    return {"schemas": [PATCH], "Operations": list(ops)}


def test_the_provider_s_user_flow_lists_creates_reads_conflicts_replaces_and_deactivates(db_client):
    h = _credential("idp-test")
    c = db_client

    got = c.get("/scim/v2/Users?startIndex=1&count=1", headers=h)
    assert got.status_code == 200 and got.headers["content-type"].startswith("application/scim+json")
    assert got.json()["totalResults"] == 0 and got.json()["Resources"] == []
    none = c.get('/scim/v2/Users?filter=userName eq "nobody@example.com"', headers=h).json()
    assert none["totalResults"] == 0

    made = c.post("/scim/v2/Users", headers=h, json=_user(externalId="00u1"))
    assert made.status_code == 201, made.text
    user = made.json()
    uid = user["id"]
    assert user["userName"] == "ada@example.com" and user["active"] is True
    assert user["name"]["givenName"] == "Ada" and user["name"]["familyName"] == "Lovelace"
    assert user["name"]["formatted"] == "Ada Lovelace" and user["externalId"] == "00u1"
    assert user["emails"][0]["value"] == "ada@example.com" and user["meta"]["location"].endswith(f"/Users/{uid}")

    assert c.get(f"/scim/v2/Users/{uid}", headers=h).json()["userName"] == "ada@example.com"
    found = c.get('/scim/v2/Users?filter=userName eq "ADA@example.com"', headers=h).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == uid
    assert c.get('/scim/v2/Users?filter=externalId eq "00u1"', headers=h).json()["totalResults"] == 1

    again = c.post("/scim/v2/Users", headers=h, json=_user())
    assert again.status_code == 409 and again.json()["scimType"] == "uniqueness"
    missing = c.get(f"/scim/v2/Users/{uuid.uuid4()}", headers=h)
    assert missing.status_code == 404 and missing.json()["status"] == "404"
    assert c.get('/scim/v2/Users?filter=title sw "x"', headers=h).json()["scimType"] == "invalidFilter"

    put = c.put(f"/scim/v2/Users/{uid}", headers=h,
                json=_user(name={"givenName": "Augusta", "familyName": "King"}, externalId="00u1"))
    assert put.status_code == 200 and put.json()["name"]["formatted"] == "Augusta King"

    # One provider deactivates with a value object, another with a path and a string.
    off = c.patch(f"/scim/v2/Users/{uid}", headers=h, json=_patch({"op": "replace", "value": {"active": False}}))
    assert off.status_code == 200 and off.json()["active"] is False
    on = c.patch(f"/scim/v2/Users/{uid}", headers=h, json=_patch({"op": "Replace", "path": "active", "value": "True"}))
    assert on.json()["active"] is True
    renamed = c.patch(f"/scim/v2/Users/{uid}", headers=h,
                      json=_patch({"op": "replace", "path": "name.familyName", "value": "Byron"},
                                  {"op": "replace", "path": 'emails[type eq "work"].value', "value": "ab@example.com"}))
    assert renamed.json()["name"]["formatted"] == "Augusta Byron"
    assert renamed.json()["emails"][0]["value"] == "ab@example.com"


def test_a_provider_sees_only_what_it_provisioned_and_never_takes_over_an_account(db_client):
    a, b = _credential("idp-a"), _credential("idp-b")
    c = db_client
    uid = c.post("/scim/v2/Users", headers=a, json=_user("grace@example.com")).json()["id"]
    assert c.get(f"/scim/v2/Users/{uid}", headers=b).status_code == 404
    assert c.patch(f"/scim/v2/Users/{uid}", headers=b,
                   json=_patch({"op": "replace", "value": {"active": False}})).status_code == 404
    assert c.get("/scim/v2/Users", headers=b).json()["totalResults"] == 0

    # An account that signed up on its own is not the provider's to claim by its address.
    _person("own@example.com")
    taken = c.post("/scim/v2/Users", headers=a, json=_user("own@example.com"))
    assert taken.status_code == 409 and taken.json()["scimType"] == "uniqueness"
    assert c.get('/scim/v2/Users?filter=userName eq "own@example.com"', headers=a).json()["totalResults"] == 0


def test_only_an_active_scim_credential_with_its_secret_is_let_in(db_client):
    c = db_client
    _credential("idp-ok")
    _credential("idp-noscope", scopes=("tool:*:invoke",))
    _credential("idp-off", active=False)
    assert c.get("/scim/v2/Users").status_code == 401
    assert c.get("/scim/v2/Users", headers={"Authorization": f"Bearer idp-ok:wrong-secret"}).status_code == 401
    assert c.get("/scim/v2/Users", headers={"Authorization": f"Bearer idp-noscope:{SECRET}"}).status_code == 401
    assert c.get("/scim/v2/Users", headers={"Authorization": f"Bearer idp-off:{SECRET}"}).status_code == 401
    ok = c.get("/scim/v2/ServiceProviderConfig", headers={"Authorization": f"Bearer idp-ok:{SECRET}"})
    assert ok.status_code == 200 and ok.json()["patch"]["supported"] is True
    types = c.get("/scim/v2/ResourceTypes", headers={"Authorization": f"Bearer idp-ok:{SECRET}"}).json()
    assert {t["id"] for t in types["Resources"]} == {"User", "Group"}

    # Turning the credential off takes effect at once, though its secret was just checked.
    from origin.db import server_credentials
    from origin.db.session import SessionLocal
    with SessionLocal() as db:
        row = server_credentials.get_by_client_id(db, "idp-ok")
        row.is_active = False
        db.commit()
    assert c.get("/scim/v2/Users", headers={"Authorization": f"Bearer idp-ok:{SECRET}"}).status_code == 401


def test_groups_are_pushed_renamed_and_their_members_added_and_removed(db_client):
    h = _credential("idp-groups")
    c = db_client
    u1 = c.post("/scim/v2/Users", headers=h, json=_user("u1@example.com")).json()["id"]
    u2 = c.post("/scim/v2/Users", headers=h, json=_user("u2@example.com")).json()["id"]

    made = c.post("/scim/v2/Groups", headers=h, json={"schemas": [GROUP], "displayName": "Engineering",
                                                       "members": [{"value": u1}]})
    assert made.status_code == 201, made.text
    gid = made.json()["id"]
    assert [m["value"] for m in made.json()["members"]] == [u1]
    assert c.post("/scim/v2/Groups", headers=h, json={"schemas": [GROUP], "displayName": "Engineering"}).status_code == 409
    assert c.get(f"/scim/v2/Users/{u1}", headers=h).json()["groups"] == [{"value": gid, "display": "Engineering"}]

    added = c.patch(f"/scim/v2/Groups/{gid}", headers=h,
                    json=_patch({"op": "add", "path": "members", "value": [{"value": u2}]}))
    assert sorted(m["value"] for m in added.json()["members"]) == sorted([u1, u2])
    removed = c.patch(f"/scim/v2/Groups/{gid}", headers=h,
                      json=_patch({"op": "remove", "path": f'members[value eq "{u1}"]'}))
    assert [m["value"] for m in removed.json()["members"]] == [u2]
    renamed = c.patch(f"/scim/v2/Groups/{gid}", headers=h,
                      json=_patch({"op": "replace", "value": {"displayName": "Platform"}}))
    assert renamed.json()["displayName"] == "Platform"
    listed = c.get('/scim/v2/Groups?filter=displayName eq "Platform"&excludedAttributes=members', headers=h).json()
    assert listed["totalResults"] == 1 and "members" not in listed["Resources"][0]

    # A member must be a person the provider provisioned.
    other = _person("stranger@example.com")
    assert c.patch(f"/scim/v2/Groups/{gid}", headers=h,
                   json=_patch({"op": "add", "path": "members", "value": [{"value": other}]})).status_code == 404

    put = c.put(f"/scim/v2/Groups/{gid}", headers=h,
                json={"schemas": [GROUP], "displayName": "Platform", "members": [{"value": u1}, {"value": u2}]})
    assert len(put.json()["members"]) == 2
    assert c.delete(f"/scim/v2/Groups/{gid}", headers=h).status_code == 204
    assert c.get(f"/scim/v2/Groups/{gid}", headers=h).status_code == 404


def test_deprovisioning_ends_the_person_s_access_everywhere_at_once(db_client):
    from origin.db.session import SessionLocal
    from origin.models.agent_approval import AgentApproval
    from origin.services import not_before

    h = _credential("idp-deprovision")
    c = db_client
    uid = c.post("/scim/v2/Users", headers=h, json=_user("leaver@example.com")).json()["id"]
    issued = {"sub": uid, "iat": int(time.time()) - 5}
    with SessionLocal() as db:
        from datetime import datetime, timedelta, timezone
        db.add(AgentApproval(jti="appr-1", grant_id="g1", person=uid, agent="a1", session_jkt="k1",
                             expires_at=datetime.now(timezone.utc) + timedelta(hours=1)))
        db.commit()
        assert not not_before.ended(db, issued)

    off = c.patch(f"/scim/v2/Users/{uid}", headers=h, json=_patch({"op": "replace", "path": "active", "value": False}))
    assert off.status_code == 200 and off.json()["active"] is False

    with SessionLocal() as db:
        # Origin refuses the earlier token, and so does every peer: the bound is what they poll.
        assert not_before.ended(db, issued)
        assert not_before.ended(db, issued, refresh=True)
        assert db.get(AgentApproval, "appr-1").revoked_at is not None
    feed = c.get("/auth/not-before?after=0")
    assert feed.status_code == 200
    doc = jwt.get_unverified_claims(feed.json()["token"])
    assert uid in {e["sub"] for e in doc["entries"]}

    # DELETE takes the person out of the provider's view; the account stays, switched off.
    assert c.delete(f"/scim/v2/Users/{uid}", headers=h).status_code == 204
    assert c.get(f"/scim/v2/Users/{uid}", headers=h).status_code == 404
    from origin.db import persons
    with SessionLocal() as db:
        assert persons.get_by_id(db, uid).deactivated_at is not None


def test_the_operator_s_deactivate_also_ends_tokens_at_every_peer(db_client):
    from origin import admin
    from origin.db.session import SessionLocal
    from origin.services import not_before

    pid = _person("operator-off@example.com")
    issued = {"sub": pid, "iat": int(time.time()) - 5}
    assert admin.run(["person", "deactivate", "operator-off@example.com", "--reason", "left"], out=lambda s: None) == 0
    with SessionLocal() as db:
        assert not_before.ended(db, issued)


def test_the_conformance_checks_pass_in_process_as_they_run_against_a_dev_node(db_client):
    """`origin.scripts.scim_check` is what an operator runs against a node; here it drives the app."""
    from origin.scripts import scim_check

    h = _credential("idp-conformance")

    def send(method, path, body=None):
        r = db_client.request(method, "/scim/v2" + path, headers=h, json=body)
        try:
            return r.status_code, r.json() if r.content else None
        except ValueError:
            return r.status_code, None
    said = []
    assert scim_check.run(send, out=said.append), "\n".join(said)
    assert said[-1] == "16 of 16 checks passed"


def test_the_operator_makes_a_provider_s_credential_once_and_turns_it_off(db_client, monkeypatch):
    from origin.db.session import SessionLocal
    from origin.scripts import scim_credential

    monkeypatch.setattr("origin.db.session.init_engine", lambda *a, **k: None)
    _person("answers@example.com")
    said = []
    assert scim_credential.main(["--client-id", "tenant-1", "--owner", "answers@example.com"], out=said.append) == 0
    bearer = said[-1].split(" ", 1)[1]
    assert bearer.startswith("tenant-1:")
    h = {"Authorization": f"Bearer {bearer}"}
    assert db_client.get("/scim/v2/Users", headers=h).status_code == 200
    assert scim_credential.main(["--client-id", "tenant-1", "--owner", "answers@example.com"], out=said.append) == 1
    assert scim_credential.main(["--client-id", "tenant-1", "--off"], out=said.append) == 0
    assert db_client.get("/scim/v2/Users", headers=h).status_code == 401
    with SessionLocal() as db:
        from origin.db import server_credentials
        assert bearer.split(":", 1)[1] not in server_credentials.get_by_client_id(db, "tenant-1").secret_hash
