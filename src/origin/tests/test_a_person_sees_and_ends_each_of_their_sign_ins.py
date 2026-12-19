"""A person sees each of their sign-ins that can still refresh, and ends one by its id.

`GET /auth/me/sign-ins` lists them, in the person's own session: each one's client, the audience
Origin narrows it to (mantle-login's, Mantle), when it began and when it was last refreshed.
`DELETE /auth/me/sign-ins/{id}` ends one: its next refresh fails, so a home node dialling on
mantle-login's sign-in stops at its next round. Another person's id ends nothing, and a delegation
lists nothing.
"""
from __future__ import annotations

from origin.tests import test_a_native_client_s_sign_in_is_narrowed_to_its_mapped_audience as n

custody_client = n.custody_client
native = n.native


def _session(person_id):
    from origin import config
    from origin.services.auth_service import create_jwt_token
    return {"Authorization": "Bearer " + create_jwt_token(
        {"sub": person_id, "email": "alice@team.test", "name": "A", "client_id": "platform",
         "aud": config.AUTHORITY_ISSUER})}


def _alice_id(answer):
    return n._claims(answer)["sub"]


def test_a_person_sees_mantle_login_s_sign_in_and_ends_it(custody_client, native):
    first = n._sign_in(custody_client).json()
    who = _session(_alice_id(first))
    listed = custody_client.get("/auth/me/sign-ins", headers=who)
    assert listed.status_code == 200, listed.text
    [mine] = [s for s in listed.json()["sign_ins"] if s["client_id"] == n.CLI]
    assert mine["audience"] == "mantle" and mine["began"] and mine["last_refreshed"]
    assert first["refresh_token"] not in listed.text

    ended = custody_client.delete(f"/auth/me/sign-ins/{mine['id']}", headers=who)
    assert ended.status_code == 200, ended.text
    assert n._refresh(custody_client, first["refresh_token"]).status_code == 400
    assert not [s for s in custody_client.get("/auth/me/sign-ins", headers=who).json()["sign_ins"]
                if s["id"] == mine["id"]]


def test_a_refresh_keeps_one_sign_in_listed(custody_client, native):
    first = n._sign_in(custody_client).json()
    assert n._refresh(custody_client, first["refresh_token"]).status_code == 200
    listed = custody_client.get("/auth/me/sign-ins", headers=_session(_alice_id(first))).json()
    assert len([s for s in listed["sign_ins"] if s["client_id"] == n.CLI]) == 1


def test_another_person_s_id_ends_nothing(custody_client, native):
    first = n._sign_in(custody_client).json()
    mine = custody_client.get("/auth/me/sign-ins",
                              headers=_session(_alice_id(first))).json()["sign_ins"][0]
    r = custody_client.delete(f"/auth/me/sign-ins/{mine['id']}", headers=_session("someone-else"))
    assert r.status_code == 404
    assert n._refresh(custody_client, first["refresh_token"]).status_code == 200


def test_a_delegation_lists_no_sign_ins(custody_client, native):
    first = n._sign_in(custody_client).json()
    r = custody_client.get("/auth/me/sign-ins",
                           headers={"Authorization": "Bearer " + first["access_token"]})
    assert r.status_code in (401, 403)
