"""Each approval request as an approval artifact in the Inbox of each person who may decide it.

Filing a request (`decision_notes.file_request`) puts one `application/vnd.agience.approval+json`
artifact, pending, in the Inbox of every person who holds `update` on the request's resource
through the ordinary grants. It names what is asked (the summary, the kind and the exact fields
with their digest) and names the person in `grantor`, so the feed shows it under Needs you. The
artifact is written with that person's own Mantle token, as theirs.

The person decides it there: setting its state is an edit, a version Mantle signs as theirs and
stamps with `decided_by`. Reading the request back (`settle`) reads each filed artifact; an
approval or decline whose `decided_by` is the person whose Inbox holds it, and who still holds
`update`, is that person's decision, and Origin records it as it records a decision on its own
page (`decision_notes.approve` and `decline`): the note is minted, bound to the digest, and spent
once, as before. A decision made on Origin's page is written onto the decider's artifact
(`mark`), so their Inbox shows it decided.

Mantle unreachable or unconfigured files nothing and reads nothing; the request and Origin's
page work as they did, and the reason is logged.
"""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from origin import config

log = logging.getLogger(__name__)

APPROVAL_TYPE = "application/vnd.agience.approval+json"
#: What a decision made by the person's own signed edit is recorded as, in the note's `amr`.
SIGNED_EDIT = "signed-version"
DECIDED = ("approved", "declined")


def inbox_id(person_id: str) -> str:
    """The person's Inbox in Mantle: the id Mantle derives for it on their first sign-in."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"agience://workspace/inbox/{person_id}"))


def approvers(db: Session, req) -> list[str]:
    """The people who may decide `req`: every person granted on its resource or on a collection
    above it who reaches `update` on the resource."""
    from origin.services import authority_ledger
    from origin.services import decision_notes as notes
    replica = authority_ledger.SqlReplica(db)
    seen, todo = set(), [req.resource_id]
    while todo:
        node = todo.pop()
        if not node or node in seen:
            continue
        seen.add(node)
        todo += [src for src, _ in replica.parents(node)]
    people = {g.grantee_id for node in seen for g in replica.grants_on(node) if g.grantee_id}
    return sorted(p for p in people if replica.is_person(p) and notes.can_approve(db, p, req))


def _mantle() -> str:
    return (getattr(config, "MANTLE_URI", "") or "").rstrip("/")


def _headers(db: Session, person_id: str) -> Optional[dict]:
    from origin.services import agent_sessions, auth_service
    try:
        person = agent_sessions._person(db, person_id)
    except Exception:
        return None
    token = auth_service.issue_mantle_token(
        person, client_id=getattr(config, "PLATFORM_CLIENT_ID", "") or "agience-client")
    return {"Authorization": f"Bearer {token}"}


def _client():
    import httpx
    return httpx.Client(timeout=15)


def file(db: Session, req, client=None) -> dict:
    """File `req` in each approver's Inbox; record and answer {person: artifact id}."""
    mantle = _mantle()
    if not mantle or not req.resource_id:
        return {}
    from origin.services import decision_notes as notes
    view = notes.request_view(db, req)
    what = {k: view[k] for k in ("kind", "level", "fields", "digest", "steps", "resource", "expires")}
    filed = dict(req.filed or {})
    with (client or _client()) as http:
        for person in approvers(db, req):
            if person in filed:
                continue
            headers = _headers(db, person)
            if headers is None:
                continue
            try:
                r = http.post(f"{mantle}/artifacts", headers=headers, json={
                    "container_id": inbox_id(person), "name": f"Approval {req.id[:8]}",
                    "content_type": APPROVAL_TYPE,
                    "context": json.dumps({
                        "title": req.summary or f"{req.kind} on {req.resource_id}", "state": "pending",
                        "grantor": person, "request": req.id, "filed_by": req.filed_by,
                        "reason": f"{req.filed_by} asks: {req.summary or req.kind}"}),
                    "content": json.dumps({"request": req.id, "page": f"/approvals?req={req.id}", **what})})
            except Exception as exc:
                log.warning("approval %s not filed for %s: %s", req.id, person, type(exc).__name__)
                continue
            if r.status_code in (200, 201) and r.json().get("id"):
                filed[person] = str(r.json()["id"])
            else:
                log.warning("approval %s not filed for %s: Mantle answered %s", req.id, person, r.status_code)
    req.filed = filed
    db.commit()
    return filed


def _context(doc: dict) -> dict:
    ctx = doc.get("context")
    if isinstance(ctx, str):
        try:
            ctx = json.loads(ctx)
        except ValueError:
            return {}
    return ctx if isinstance(ctx, dict) else {}


def _when(raw) -> datetime:
    try:
        t = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def settle(db: Session, req, client=None):
    """Record the first decision a filed artifact holds, made by the person whose Inbox holds it,
    while `req` is open. Answers `req`."""
    from origin.services import decision_notes as notes
    mantle = _mantle()
    if not mantle or not req.filed or req.state != "pending" or not notes.is_open(req):
        return req
    with (client or _client()) as http:
        for person, artifact in sorted(req.filed.items()):
            headers = _headers(db, person)
            if headers is None:
                continue
            try:
                r = http.get(f"{mantle}/artifacts/{artifact}", headers=headers)
            except Exception as exc:
                log.warning("approval %s not read for %s: %s", req.id, person, type(exc).__name__)
                continue
            if r.status_code != 200:
                continue
            ctx = _context(r.json())
            state = ctx.get("state")
            if state not in DECIDED or ctx.get("decided_by") != person:
                continue
            try:
                if state == "approved":
                    return notes.approve(db, req, person_id=person, digest=req.digest,
                                         auth_time=_when(ctx.get("decided_at")), amr=[SIGNED_EDIT])
                return notes.decline(db, req, person_id=person, digest=req.digest,
                                     reason=str(ctx.get("reason") or ""))
            except notes.NoteRefused as e:
                log.warning("approval %s by %s not recorded: %s", req.id, person, e)
    return req


def mark(db: Session, req, person_id: str, client=None) -> bool:
    """Write a decision made on Origin's page onto the decider's own artifact: its context as it
    stands with the decision set, since an update replaces every key it does not state."""
    mantle = _mantle()
    artifact = (req.filed or {}).get(person_id)
    if not mantle or not artifact or req.state not in DECIDED:
        return False
    headers = _headers(db, person_id)
    if headers is None:
        return False
    try:
        with (client or _client()) as http:
            got = http.get(f"{mantle}/artifacts/{artifact}", headers=headers)
            if got.status_code != 200:
                return False
            ctx = {**_context(got.json()), "state": req.state,
                   "reason": req.decline_reason or "decided on Origin's page"}
            r = http.patch(f"{mantle}/artifacts/{artifact}", headers=headers, json={"context": json.dumps(ctx)})
    except Exception as exc:
        log.warning("approval %s not marked for %s: %s", req.id, person_id, type(exc).__name__)
        return False
    return r.status_code in (200, 201)
