"""The SCIM 2.0 conformance checks a provider runs before it provisions, against a running Origin.

    SCIM_BEARER='<client_id>:<secret>' python -m origin.scripts.scim_check https://<origin>/scim/v2

The steps are the ones a provider's SCIM test suite runs: discovery, list and paging, a filter that
finds nothing, create, read, a filter that finds it, a duplicate refused as a conflict, an unknown
id as not found, deactivate, replace, groups (create with a member, remove and add a member, find
by name, delete) and delete. Each step prints PASS or FAIL; the exit code is 0 only when all pass.
It makes one user and one group with a random name and deletes both (the user stays as a
switched-off account, as every deprovisioned one does). The bearer comes from the environment, so
it is never on a command line.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from typing import Callable, Optional

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

#: send(method, path, body) -> (status, parsed JSON body or None)
Send = Callable[[str, str, Optional[dict]], tuple]


def http_sender(base: str, bearer: str, timeout: float = 20.0) -> Send:
    base = base.rstrip("/")

    def send(method: str, path: str, body: Optional[dict] = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method, headers={
            "Authorization": f"Bearer {bearer}", "Accept": "application/scim+json",
            **({"Content-Type": "application/scim+json"} if data is not None else {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None
    return send


def run(send: Send, out: Callable[[str], None] = print) -> bool:
    """Every step in order; True when all pass. A step that cannot run (an earlier one made
    nothing) fails."""
    tag = uuid.uuid4().hex[:10]
    user_name = f"scim-check-{tag}@example.com"
    results: list[bool] = []
    state: dict = {}

    def step(name: str, ok: bool, detail: str = "") -> bool:
        results.append(bool(ok))
        out(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))
        return bool(ok)

    def q(text: str) -> str:
        return urllib.request.quote(text, safe="")

    s, b = send("GET", "/ServiceProviderConfig", None)
    step("ServiceProviderConfig answers and supports PATCH", s == 200 and (b or {}).get("patch", {}).get("supported") is True, f"{s}")
    s, b = send("GET", "/Users?startIndex=1&count=1", None)
    step("Users lists with paging", s == 200 and isinstance((b or {}).get("Resources"), list)
         and isinstance(b.get("totalResults"), int) and b.get("startIndex") == 1, f"{s}")
    s, b = send("GET", "/Users?filter=" + q(f'userName eq "{user_name}"'), None)
    step("a filter for an unknown userName finds nothing", s == 200 and (b or {}).get("totalResults") == 0, f"{s}")

    body = {"schemas": [USER], "userName": user_name, "active": True, "externalId": f"ext-{tag}",
            "name": {"givenName": "Scim", "familyName": "Check"},
            "emails": [{"value": user_name, "primary": True, "type": "work"}]}
    s, b = send("POST", "/Users", body)
    made = s == 201 and isinstance((b or {}).get("id"), str) and b.get("active") is True
    step("a user is created", made, f"{s} {b}")
    uid = (b or {}).get("id") if made else None
    state["uid"] = uid
    if uid:
        s, b = send("GET", f"/Users/{uid}", None)
        step("the user reads back", s == 200 and (b or {}).get("userName") == user_name, f"{s}")
        s, b = send("GET", "/Users?filter=" + q(f'userName eq "{user_name}"'), None)
        step("a filter for its userName finds it", s == 200 and (b or {}).get("totalResults") == 1
             and b["Resources"][0].get("id") == uid, f"{s}")
        s, b = send("POST", "/Users", body)
        step("a duplicate is refused as a conflict", s == 409, f"{s}")
    else:
        for name in ("the user reads back", "a filter for its userName finds it", "a duplicate is refused as a conflict"):
            step(name, False, "no user was made")
    s, _ = send("GET", f"/Users/{uuid.uuid4()}", None)
    step("an unknown user id is not found", s == 404, f"{s}")

    if uid:
        s, b = send("PATCH", f"/Users/{uid}", {"schemas": [PATCH], "Operations": [
            {"op": "replace", "value": {"active": False}}]})
        step("PATCH active false deactivates", s == 200 and (b or {}).get("active") is False, f"{s}")
        s, b = send("PUT", f"/Users/{uid}", {**body, "active": False, "name": {"givenName": "Scimmed", "familyName": "Check"}})
        step("PUT replaces the name", s == 200 and (b or {}).get("name", {}).get("givenName") == "Scimmed", f"{s}")
    else:
        step("PATCH active false deactivates", False, "no user was made")
        step("PUT replaces the name", False, "no user was made")

    group_name = f"scim-check-{tag}"
    s, b = send("POST", "/Groups", {"schemas": [GROUP], "displayName": group_name,
                                    "members": [{"value": uid}] if uid else []})
    gid = (b or {}).get("id") if s == 201 else None
    step("a group is created with its member", bool(gid) and [m.get("value") for m in (b or {}).get("members", [])] == ([uid] if uid else []), f"{s}")
    if gid and uid:
        s, b = send("PATCH", f"/Groups/{gid}", {"schemas": [PATCH], "Operations": [
            {"op": "remove", "path": f'members[value eq "{uid}"]'}]})
        step("a member is removed", s == 200 and (b or {}).get("members") == [], f"{s}")
        s, b = send("PATCH", f"/Groups/{gid}", {"schemas": [PATCH], "Operations": [
            {"op": "add", "path": "members", "value": [{"value": uid}]}]})
        step("a member is added", s == 200 and [m.get("value") for m in (b or {}).get("members", [])] == [uid], f"{s}")
    else:
        step("a member is removed", False, "no group or user was made")
        step("a member is added", False, "no group or user was made")
    s, b = send("GET", "/Groups?filter=" + q(f'displayName eq "{group_name}"'), None)
    step("a filter for its displayName finds the group", s == 200 and (b or {}).get("totalResults") == 1, f"{s}")
    if gid:
        s, _ = send("DELETE", f"/Groups/{gid}", None)
        gone, _ = send("GET", f"/Groups/{gid}", None)
        step("the group is deleted", s == 204 and gone == 404, f"{s} then {gone}")
    else:
        step("the group is deleted", False, "no group was made")
    if uid:
        s, _ = send("DELETE", f"/Users/{uid}", None)
        gone, _ = send("GET", f"/Users/{uid}", None)
        step("the user is deleted", s == 204 and gone == 404, f"{s} then {gone}")
    else:
        step("the user is deleted", False, "no user was made")

    out(f"{sum(results)} of {len(results)} checks passed")
    return all(results)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__)
        return 2
    bearer = os.environ.get("SCIM_BEARER", "").strip()
    if not bearer:
        print("SCIM_BEARER is not set (the <client_id>:<secret> the provider sends)")
        return 2
    return 0 if run(http_sender(argv[0], bearer)) else 1


if __name__ == "__main__":
    sys.exit(main())
