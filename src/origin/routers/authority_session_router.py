"""Authority changes made in the person's own Origin session.

Mantle holds every person's access token, so no change to authority is taken on one: the web app
calls Origin directly, carrying the person's Origin session cookie (HttpOnly, SameSite=Strict on
Origin's host would not travel cross-site, so the web app's session for this route is the same
cookie sent with `credentials: "include"`; see below), and Origin decides the entry by the same
ledger rules as any of the person's, appended as theirs (`authority_ledger.session_entry`).

    POST /auth/me/authority/entries          {"entry": <edge entry>}  -> the receipt
    GET  /auth/me/authority/grants?resource_id=<id>                  -> {"grants": [...]}
    POST /auth/me/authority/preview          {resource_id}  -> {resource_detail, parents[], parent_details[], grantees[], preview}
    POST /auth/me/authority/invites          {resource_id, actions[], email, preview, resource_name?, expires_at?}
    POST /auth/me/authority/invite-target    {email}: the canonical address's digest, for an invite made at Mantle
    POST /auth/me/authority/invites/{id}/mail {email, token, resource_name?}: mail an invite made at Mantle
    POST /auth/me/authority/invite-context   {token}
    POST /auth/me/authority/claim            {token}
    POST /auth/me/authority/narrow           {audience, scope?}  -> a delegation narrowed to it
    POST /auth/me/authority/mantle-token     -> the person's token addressed to Mantle
    POST /auth/me/authority/person-token     -> the person's own token, renewed
    POST /auth/me/authority/new-accounts-receive/backfill   {expires?}
         -> {collection, grants[], request, page}: the dry run, filed for approval
    POST /auth/me/authority/new-accounts-receive/backfill/{req}/run  -> {granted, held, refused[]}
        401 no live Origin session   403 refused (CSRF, the ledger's rule, or an invite
        from an account whose address is not verified)   400 malformed
        404 a grant or invite Origin does not hold

Grants are Origin's own record (review 13, H2). The person's view of a resource's grants is read
from Origin's replica in the session. A direct grant, its change and its revoke are made at Mantle
on the person's proof for exactly that entry (`POST /auth/me/authority/grant-proof`), which Origin
co-signs; no route here makes, changes or revokes one. The generic route makes edge changes only.

Invites are Origin's to make and to mail. Origin mints the
claim token, targets the invite at the address the owner gives (claimable once, by the person whose
verified address it is), and mails the link there, as it mails sign-in codes. The token is in that
mail alone: no answer carries it, Mantle never sees the address or the link, and a claim by anyone
else refuses and spends nothing.

Cross-site request forgery: a request is taken only with the custom header `X-Origin-Session`
(which no form or simple cross-site request can set, and which a browser sends cross-origin only
after a preflight Origin answers for the web app alone) and an `Origin` (or, without one, a
`Referer`) that is the web app (`APP_URI`) or Origin itself. Plain grants need no step-up; a job
grant is not made here (`POST /auth/me/job-grants`, with its step-up).

The preflight for this route is answered here (`SessionCORS`), with credentials, for the web app
and Origin only; Origin's general CORS policy stays without credentials.
"""
from __future__ import annotations

import logging
from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from origin.db.session import get_db
from origin.services import invite_settle

logger = logging.getLogger(__name__)

PREFIX = "/auth/me/authority"
HEADER = "X-Origin-Session"

authority_session_router = APIRouter(prefix=PREFIX, tags=["Authority"])


def _origin_of(url: str) -> Optional[str]:
    try:
        p = urlparse(url or "")
    except ValueError:
        return None
    if not p.scheme or not p.netloc:
        return None
    return f"{p.scheme}://{p.netloc}".lower()


def trusted_origins() -> set:
    """The web app and Origin itself: the only pages that may make an authority change."""
    from origin import config
    out = set()
    for u in (config.APP_URI, config.ORIGIN_URI, getattr(config, "AUTHORITY_ISSUER", "")):
        o = _origin_of(u)
        if o:
            out.add(o)
    return out


def _check_csrf(request: Request) -> None:
    if request.headers.get(HEADER) is None:
        raise HTTPException(status_code=403, detail=f"the {HEADER} header is required")
    origin = request.headers.get("origin")
    source = _origin_of(origin) if origin else _origin_of(request.headers.get("referer", ""))
    if source is None or source not in trusted_origins():
        raise HTTPException(status_code=403, detail="an authority change comes from the web app "
                            "or Origin's own pages")


def _person(request: Request, db: Session) -> str:
    from origin.db import persons as db_persons
    from origin.services import origin_session
    from origin.services.auth_service import refuse_if_deactivated

    _check_csrf(request)
    person = origin_session.person_of(request, db)
    if not person:
        logger.warning("authority %s refused 401: Origin session %s", request.url.path,
                       origin_session.refusal(request, db))
        raise HTTPException(status_code=401, detail="sign in at Origin: an authority change is "
                            "made in your Origin session")
    row = db_persons.get_by_id(db, str(person))
    if row is None:
        logger.warning("authority %s refused 401: Origin session's person not found",
                       request.url.path)
        raise HTTPException(status_code=401, detail="sign in at Origin: an authority change is "
                            "made in your Origin session")
    refuse_if_deactivated(row)
    return str(person)


@authority_session_router.post("/narrow")
def narrow(request: Request, body: dict = Body(default={}), db: Session = Depends(get_db)):
    """A delegation for the signed-in person narrowed to one audience and its scopes (review 23,
    H1): made only here, in the person's Origin session, never on a bearer Mantle could hold."""
    from origin.routers.auth_router import narrow_for_person

    person = _person(request, db)
    audience, scope = body.get("audience"), body.get("scope")
    if not isinstance(audience, str) or (scope is not None and not isinstance(scope, str)):
        raise HTTPException(status_code=400, detail="an audience, and optionally a scope")
    return narrow_for_person(db, person, audience, scope)


@authority_session_router.post("/mantle-token")
def mantle_token(request: Request, body: dict = Body(default={}),
                 db: Session = Depends(get_db)):
    """The signed-in person's token addressed to Mantle (review 23, H1): what the web app calls
    Mantle on. Origin takes it as no session and exchanges it for nothing.

    `expect_sub` names the person the web app has signed in. The browser's Origin session may be
    someone else's (another tab signed in at Origin), and the web app must never call Mantle as
    them: a session for another person answers 409 and issues nothing."""
    from origin import config
    from origin.db import persons as db_persons
    from origin.services import auth_service

    person_id = _person(request, db)
    expected = (body or {}).get("expect_sub") if isinstance(body, dict) else None
    if expected is not None and str(expected) != str(person_id):
        raise HTTPException(status_code=409, detail="this browser's Origin session is another "
                            "person's: sign in again")
    person = db_persons.get_by_id(db, person_id)
    if person is None:
        raise HTTPException(status_code=401, detail="Invalid subject")
    token = auth_service.issue_mantle_token(
        person, client_id=getattr(config, "PLATFORM_CLIENT_ID", "") or "agience-client")
    return {"access_token": token, "token_type": "bearer",
            "expires_in": auth_service.MANTLE_TOKEN_TTL_SECONDS}


@authority_session_router.post("/person-token")
def person_token(request: Request, body: dict = Body(default={}),
                 db: Session = Depends(get_db)):
    """The signed-in person's own token, as their sign-in gave it to the web app, issued again in
    their Origin session: the web app renews the token it holds here before it expires, and on a
    401, so a person stays signed in while the session lasts (`origin_session`: hours unused, days
    in all) and the browser holds no refresh token. Two tabs renewing at once each get one; nothing
    rotates.

    `expect_sub` names the person the web app has signed in, as for `mantle-token`: a session for
    another person answers 409 and issues nothing."""
    from origin import config
    from origin.db import persons as db_persons
    from origin.routers.auth_router import _compute_roles
    from origin.services.auth_service import (access_token_expires_in_seconds, create_jwt_token,
                                              person_token_claims, refuse_if_deactivated,
                                              refuse_if_not_admitted)

    person_id = _person(request, db)
    expected = (body or {}).get("expect_sub") if isinstance(body, dict) else None
    if expected is not None and str(expected) != str(person_id):
        raise HTTPException(status_code=409, detail="this browser's Origin session is another "
                            "person's: sign in again")
    person = db_persons.get_by_id(db, person_id)
    if person is None:
        raise HTTPException(status_code=401, detail="Invalid subject")
    refuse_if_deactivated(person)
    refuse_if_not_admitted(person)
    claims = person_token_claims(
        person, client_id=getattr(config, "PLATFORM_CLIENT_ID", "") or "agience-client",
        roles=_compute_roles(str(person.id)))
    return {"access_token": create_jwt_token(claims), "token_type": "bearer",
            "expires_in": access_token_expires_in_seconds()}


@authority_session_router.post("/grant-proof")
def grant_proof(request: Request, body: dict = Body(default={}), db: Session = Depends(get_db)):
    """The signed-in person's proof for one grant change Mantle prepared (`POST /grants/prepare`):
    a token bound to that entry's digest, good once, for 60 seconds. Mantle relays it with the
    change, and Origin's co-signer takes the change on it. Issued only here, in the person's
    Origin session, never on a token a node holds."""
    from origin.services import grant_proof as _grant_proof

    person = _person(request, db)
    entry = (body or {}).get("entry") if isinstance(body, dict) else None
    if not isinstance(entry, dict) or entry.get("kind") != "grant":
        raise HTTPException(status_code=400, detail="a grant entry, as Mantle prepared it")
    resource_id = str(entry.get("resource_id") or "")
    if (entry.get("state") == "active" and entry.get("grantee_type") == "user"
            and _may_share(db, person, resource_id)):
        # As for a grant made here: the owner confirmed Origin's preview of the item (review 15).
        _confirmed_preview(db, resource_id, body)
    return {"proof": _grant_proof.issue(person, entry),
            "expires_in": _grant_proof.TTL_SECONDS}


def _append(db: Session, person: str, entry: dict, proof: Optional[dict] = None) -> dict:
    from origin.services import authority_ledger
    try:
        return authority_ledger.session_entry(db, person, entry, proof)
    except authority_ledger.EntryRefused as exc:
        logger.warning("session authority entry refused for %s: %s", person, exc)
        raise HTTPException(status_code=exc.status, detail=str(exc))


@authority_session_router.post("/entries")
def session_entry(request: Request, body: dict = Body(...), db: Session = Depends(get_db)):
    """An edge change the person makes in their Origin session. Grants, denies and invites have
    their own routes, built from Origin's own record (review 13, H2)."""
    person = _person(request, db)
    entry = body.get("entry")
    if not isinstance(entry, dict):
        raise HTTPException(status_code=400, detail="body.entry is a ledger entry")
    if entry.get("kind") not in ("edge.add", "edge.remove"):
        raise HTTPException(status_code=400, detail="this route makes edge changes; a grant, deny "
                            "or invite is made at /auth/me/authority/grants or /invites")
    return _append(db, person, entry)


def _grant_view(g) -> dict:
    return {"grant_id": g.grant_id, "grantee_id": g.grantee_id, "grantee_type": g.grantee_type,
            "resource_id": g.resource_id,
            "actions": [a for a in (g.actions or "").split(",") if a], "effect": g.effect,
            "state": g.state, "expires_at": g.expires_at, "target_kind": g.target_kind}


def _display_name(db: Session, person_id: str) -> str:
    """A person's display name at Origin (`Person.name`), the same record the preview's creators
    are named from; "" for anyone Origin holds no name for. Never their address."""
    import uuid as _uuid

    from origin.models.person import Person
    try:
        who = db.get(Person, _uuid.UUID(str(person_id)))
    except (ValueError, TypeError):
        return ""
    return (getattr(who, "name", "") or "") if who is not None else ""


def _listed(db: Session, g, admin: bool = False) -> dict:
    """A grant as the sharing dialog lists it: a person grantee named, and an invite with how many
    times it was claimed, so a spent one is shown as spent. A pending invite's address and sent time
    go only to an admin of the item (admin)."""
    v = _grant_view(g)
    if g.grantee_type == "user":
        # By display name, else verified address, as an invite names its sender.
        v["grantee_name"] = _inviter(db, g.grantee_id)
    if g.grantee_type == "invite":
        from origin.models.authority_ledger import InviteAddress
        from origin.services import replica_store as rs
        v["max_claims"] = g.max_claims
        v["claims"] = rs.count(db, rs.GRANTS, claimed_from=g.grant_id)
        # Whom a pending email invite went to, and when: only while it is pending.
        waiting = admin and invite_settle.pending(g, v["claims"])
        sent = db.get(InviteAddress, g.grant_id) if waiting else None
        if sent is not None:
            v["invited_address"] = sent.email
            v["sent_at"] = sent.sent_at.isoformat() if sent.sent_at else None
    return v


def _may_share(db: Session, person: str, resource_id: str) -> bool:
    from origin.services import authority_ledger
    return authority_ledger.reach(db).has_any_action(person, resource_id, "share", "admin")


def _may_admin(db: Session, person: str, resource_id: str) -> bool:
    from origin.services import authority_ledger
    return authority_ledger.reach(db).has_any_action(person, resource_id, "admin")


def _actions(value) -> list:
    if not isinstance(value, list) or not value or not all(isinstance(a, str) for a in value):
        raise HTTPException(status_code=400, detail="actions is a list of CRUDEASIO names")
    return value


def _held(db: Session, grant_id: str):
    from origin.services import replica_store as rs
    row = rs.get(db, rs.GRANTS, grant_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Origin holds no grant with this id")
    return row


def _entry_from(row, **changes) -> dict:
    v = _grant_view(row)
    entry = {"kind": "grant", "grant_id": v["grant_id"], "grantee_id": v["grantee_id"],
             "grantee_type": v["grantee_type"], "resource_id": v["resource_id"],
             "actions": v["actions"], "effect": v["effect"], "state": v["state"],
             "expires_at": v["expires_at"],
             "target": ({"kind": row.target_kind, "digest": row.target_digest}
                        if row.target_kind else None),
             "max_claims": row.max_claims,
             **({"name": row.name} if getattr(row, "name", None) else {})}
    entry.update(changes)
    return entry


def _preview_of(db: Session, resource_id: str) -> dict:
    """What Origin holds about a resource, for the owner to confirm before an invite or grant is
    made on it (review 15, L4): the resource itself (its creator, creation date, and how many
    members and grantees it has, review 17), its creation chain up to its root (ids, each with its
    creator and date), and the active grants on it and on each of those parents, which reach it. `preview` is the digest of exactly this; a
    make names it, and is refused if Origin holds something else by then."""
    import hashlib
    import json as _json

    from origin.services import authority_ledger
    from origin.services import replica_store as rs
    rc = authority_ledger.reach(db)
    parents, cur, seen = [], resource_id, {resource_id}
    while True:
        p = rc.origin_parent(cur)
        if not p or not p[0] or p[0] in seen:
            break
        cur = str(p[0])
        seen.add(cur)
        parents.append(cur)
    rows = rs.find(db, rs.GRANTS, among={"resource_id": [resource_id, *parents]}, state="active",
                   order_by=("resource_id", "grant_id"))
    grantees = [{"resource_id": g.resource_id, "grantee_id": g.grantee_id,
                 "grantee_type": g.grantee_type, "effect": g.effect,
                 # Named only on the item itself: a grantee up the chain is reached through it,
                 # and naming them would let an owner of a child read names off a parent.
                 **({"grantee_name": _display_name(db, g.grantee_id)}
                    if g.grantee_type == "user" and g.resource_id == resource_id else {}),
                 "actions": [a for a in (g.actions or "").split(",") if a],
                 "target_kind": g.target_kind} for g in rows]
    from origin.services import replica_store as rs
    me = _node_detail(db, resource_id)
    me["members"] = rs.count(db, rs.EDGES, src=resource_id)
    me["grantees"] = sum(1 for g in grantees if g["resource_id"] == resource_id)
    held = {"resource_id": resource_id, "resource_detail": me, "parents": parents,
            "parent_details": [_node_detail(db, n) for n in parents], "grantees": grantees}
    digest = hashlib.sha256(_json.dumps(held, sort_keys=True,
                                        separators=(",", ":")).encode()).hexdigest()
    return {**held, "preview": digest}


def _node_detail(db: Session, node_id: str) -> dict:
    """What Origin holds about a node that a person recognizes (review 16, L3), since it holds no
    item names: who brought it into being (their display name at Origin) and when."""
    import uuid as _uuid

    from origin.services import ledger_store
    from origin.services import replica_store as rs
    from origin.models.person import Person

    node = rs.get(db, rs.NODES, node_id)
    creator, when = "", None
    if node is not None:
        try:
            who = db.get(Person, _uuid.UUID(str(node.created_by))) if node.created_by else None
        except (ValueError, TypeError):
            who = None
        creator = (getattr(who, "name", "") or "") if who is not None else ""
        entry = ledger_store.entry(db, node.seq)
        if entry is not None and entry.created_time is not None:
            when = entry.created_time.isoformat()
    return {"id": node_id, "creator": creator or ("the platform" if node is not None
                                                   and not node.created_by else "someone"),
            "created_at": when}


def _confirmed_preview(db: Session, resource_id: str, body: dict) -> None:
    """The make names the preview the owner confirmed, and Origin still holds what it showed."""
    if body.get("preview") != _preview_of(db, resource_id)["preview"]:
        raise HTTPException(status_code=409, detail="confirm Origin's preview of this item first "
                            "(POST /auth/me/authority/preview); what Origin holds changed or was "
                            "not previewed")


@authority_session_router.post("/preview")
def preview(request: Request, body: dict = Body(...), db: Session = Depends(get_db)):
    """What Origin holds about a resource (its parent chain and grantees), for a person who may
    share it, shown before an invite or grant is made on it (review 15)."""
    person = _person(request, db)
    resource_id = body.get("resource_id")
    if not isinstance(resource_id, str) or not resource_id:
        raise HTTPException(status_code=400, detail="resource_id is required")
    if not _may_share(db, person, resource_id):
        raise HTTPException(status_code=403, detail="you hold neither Share nor Admin on this")
    return _preview_of(db, resource_id)


@authority_session_router.get("/grants")
def list_grants(request: Request, resource_id: str, db: Session = Depends(get_db)):
    """Origin's own record of the grants on a resource, for a person who may share it: names for
    each person grantee, and a pending invite's address and sent time only for an admin."""
    from origin.services import replica_store as rs

    person = _person(request, db)
    if not _may_share(db, person, resource_id):
        raise HTTPException(status_code=403, detail="you hold neither Share nor Admin on this")
    rows = rs.find(db, rs.GRANTS, resource_id=resource_id)
    invite_settle.forget_addresses(db, *[g.grant_id for g in rows if g.grantee_type == "invite"])
    admin = _may_admin(db, person, resource_id)
    return {"resource_id": resource_id, "grants": [_listed(db, g, admin) for g in rows]}


def _invite_by_token(db: Session, token):
    import hashlib

    from origin.services import replica_store as rs

    if not isinstance(token, str) or not token:
        raise HTTPException(status_code=400, detail="body.token is the invite's token")
    digest = hashlib.sha256(token.encode()).hexdigest()
    inv = rs.first(db, rs.GRANTS, grantee_type="invite", grantee_id=digest)
    if inv is None:
        raise HTTPException(status_code=404, detail="no invite for this token")
    return inv


def _for(db: Session, person: str, inv) -> bool:
    """Does the invite name this person (their verified address, or their id)?"""
    from origin.services import authority_ledger
    if not inv.target_kind:
        return False
    if inv.target_kind == "user_id":
        return authority_ledger.target_digest("user_id", person) == inv.target_digest
    ident = authority_ledger.reach(db).r.identity(person)
    email, verified = ident or ("", False)
    if not verified or "@" not in email:
        return False
    value = email if inv.target_kind == "email" else email.split("@", 1)[1]
    return authority_ledger.target_digest(inv.target_kind, value) == inv.target_digest


@authority_session_router.post("/invites")
async def make_invite(request: Request, body: dict = Body(...), db: Session = Depends(get_db)):
    """An invite Origin makes and mails: targeted at the address the owner
    gives, claimable once, its link in that mail alone."""
    import hashlib
    import secrets as _secrets
    import uuid as _uuid

    from origin import config
    from origin.services import authority_ledger, email_service

    person, owner, email = _invite_sender(request, db, body)
    resource_id = body.get("resource_id")
    if not isinstance(resource_id, str) or not resource_id:
        raise HTTPException(status_code=400, detail="resource_id is required")
    actions = _actions(body.get("actions"))
    # The name the owner typed or confirmed for what they share (review 14): echoed in the answer
    # and named in the mail, so the owner sees what Origin will invite to, not what Mantle said.
    name = " ".join(str(body.get("resource_name") or "").split())[:120] or "a shared item"
    if not _may_share(db, person, resource_id):
        raise HTTPException(status_code=403, detail="you hold neither Share nor Admin on this")
    _confirmed_preview(db, resource_id, body)
    token = _secrets.token_urlsafe(32)
    entry = {"kind": "grant", "grant_id": f"inv-{_uuid.uuid4()}",
             "grantee_id": hashlib.sha256(token.encode()).hexdigest(), "grantee_type": "invite",
             "resource_id": resource_id, "actions": actions, "effect": "allow",
             "state": "active", "expires_at": body.get("expires_at"),
             "target": {"kind": "email",
                        "digest": authority_ledger.target_digest("email", email)},
             "max_claims": 1}
    _append(db, person, entry)
    link = f"{(config.APP_URI or config.ORIGIN_URI).rstrip('/')}/invite/{token}"
    sent = await email_service.send_invite(email, _display_name(db, person), name, link,
                                           from_email=owner.email)
    if not sent:
        # Never left live unmailed: the owner sees the failure and the invite is withdrawn.
        _append(db, person, {**entry, "state": "revoked"})
        raise HTTPException(status_code=502, detail="the invite could not be mailed")
    from origin.models.authority_ledger import InviteAddress
    db.add(InviteAddress(grant_id=entry["grant_id"], email=email))
    db.commit()
    return {"invite_id": entry["grant_id"], "resource_id": resource_id, "resource_name": name,
            "actions": actions, "expires_at": entry["expires_at"], "email": email}


def _invite_sender(request: Request, db: Session, body: dict):
    """The person sending an invite, their account, and the invitee's address in its canonical
    form, once the invite could be mailed and claimed: the sender's address is verified (the mail
    names them by it), Origin has mail, and the address could take an account."""
    import uuid as _uuid

    from origin.db import persons as db_persons
    from origin.models.person import Person
    from origin.services import email_service
    from origin.services.email_address import canonical_email
    from origin.services.person_service import registration_paused

    person = _person(request, db)
    owner = db.get(Person, _uuid.UUID(person)) if _is_uuid(person) else None
    if owner is None or not owner.email_verified or "@" not in (owner.email or ""):
        raise HTTPException(status_code=403, detail="verify your email address first: an invite "
                            "names its sender by their verified address")
    # The target is the canonical form: a claimant's stored address is canonical, so an invite to
    # `x@d.com.` or `x@BÜCHER.de` would otherwise name a digest no account could ever match.
    try:
        email = canonical_email(str(body.get("email") or "").strip())
    except ValueError:
        raise HTTPException(status_code=400, detail="email is the invitee's address")
    if len(email) > 254:
        raise HTTPException(status_code=400, detail="email is the invitee's address")
    if registration_paused() and db_persons.get_by_email(db, email) is None:
        raise HTTPException(status_code=409, detail="new accounts are paused, and this address "
                            "has none: the invite could not be claimed")
    if not email_service.is_configured():
        raise HTTPException(status_code=503, detail="Origin has no mail configured to send it")
    return person, owner, email


@authority_session_router.post("/invite-target")
def invite_target(request: Request, body: dict = Body(...), db: Session = Depends(get_db)):
    """An invite's target as the ledger carries it, for an invite made at Mantle (review 19): the
    digest of the invitee's canonical address, so the address never reaches Mantle. Refused as
    `/invites` would refuse the invite, before anything is made."""
    from origin.services import authority_ledger
    _person_id, _owner, email = _invite_sender(request, db, body)
    return {"kind": "email", "digest": authority_ledger.target_digest("email", email),
            "email": email}


@authority_session_router.post("/invites/{invite_id}/mail")
async def mail_invite(invite_id: str, request: Request, body: dict = Body(...),
                      db: Session = Depends(get_db)):
    """Mail an invite made at Mantle on the person's proof (review 19): Origin co-signed it, so it
    holds it. Mailed only by the person who made it, with its own claim token and the address its
    target names; the address is kept while the invite is pending, as `/invites` keeps it. A mail
    that fails is answered 502, and the sender revokes the invite at Mantle."""
    import hashlib

    from origin import config
    from origin.models.authority_ledger import InviteAddress
    from origin.services import authority_ledger, email_service
    from origin.services import replica_store as rs

    person, owner, email = _invite_sender(request, db, body)
    if rs.get(db, rs.GRANTS, invite_id) is None:
        return await _mail_core_invite(invite_id, person, owner, email, body, db)
    inv = _live_invite(db, invite_id)
    if str(inv.created_by or "") != person:
        raise HTTPException(status_code=404, detail="no live invite with this id that you made")
    token = body.get("token")
    if not isinstance(token, str) or hashlib.sha256(token.encode()).hexdigest() != inv.grantee_id:
        raise HTTPException(status_code=403, detail="the token is not this invite's")
    if inv.target_kind != "email" or (
            authority_ledger.target_digest("email", email) != inv.target_digest):
        raise HTTPException(status_code=403, detail="the address is not the one this invite names")
    name = " ".join(str(body.get("resource_name") or "").split())[:120] or "a shared item"
    link = f"{(config.APP_URI or config.ORIGIN_URI).rstrip('/')}/invite/{token}"
    if not await email_service.send_invite(email, _display_name(db, person), name, link,
                                           from_email=owner.email):
        raise HTTPException(status_code=502, detail="the invite could not be mailed: revoke it")
    if db.get(InviteAddress, invite_id) is None:
        db.add(InviteAddress(grant_id=invite_id, email=email))
        db.commit()
    return {"invite_id": invite_id, "resource_id": inv.resource_id, "resource_name": name,
            "email": email}


async def _mail_core_invite(invite_id: str, person: str, owner, email: str, body: dict,
                            db: Session) -> dict:
    """Mail an invite made at Mantle on an item only its core holds, which Origin's ledger never
    sees: kept as a core invite (`services.core_invites`), about the person it goes to and
    nothing about reach, then mailed as any invite. The core checks the token when it is claimed."""
    from origin import config
    from origin.services import core_invites, email_service

    token, resource_id = body.get("token"), body.get("resource_id")
    if not isinstance(token, str) or not token:
        raise HTTPException(status_code=400, detail="token is the invite's claim token")
    if not isinstance(resource_id, str) or not resource_id or len(resource_id) > 128:
        raise HTTPException(status_code=404, detail="Origin holds no grant with this id")
    name = " ".join(str(body.get("resource_name") or "").split())[:120] or "a shared item"
    try:
        row = core_invites.record(db, invite_id=invite_id, inviter=person, email=email, token=token,
                                  resource_id=resource_id, resource_name=name,
                                  actions=body.get("actions"))
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    if not core_invites.pending(row):
        raise HTTPException(status_code=404, detail="no live invite with this id that you made")
    link = f"{(config.APP_URI or config.ORIGIN_URI).rstrip('/')}/invite/{token}"
    if not await email_service.send_invite(email, _display_name(db, person), row.resource_name,
                                           link, from_email=owner.email):
        raise HTTPException(status_code=502, detail="the invite could not be mailed: revoke it")
    return {"invite_id": invite_id, "resource_id": row.resource_id,
            "resource_name": row.resource_name, "email": email}


def _core_invite_view(db: Session, person: str, row) -> dict:
    """What a core invite is, for the person opening it: as `invite-context` answers a ledger
    invite. Its actions are what its maker sent with the mail (the core holds its reach)."""
    from origin.services import core_invites
    return {"invite_id": row.invite_id, "resource_id": row.resource_id,
            "resource_name": row.resource_name, "actions": core_invites.actions_of(row),
            "expires_at": None,
            "state": core_invites.state_for(row, person),
            "for_you": core_invites.names(db, person, row),
            "address_verified": _verified(db, person)}


def _core_claim(db: Session, person: str, row, token=None) -> dict:
    from origin.services import core_invites
    try:
        return core_invites.claim(db, row, person, token)
    except core_invites.ClaimRefused as exc:
        logger.warning("core invite claim refused for %s: %s", person, exc.detail)
        raise HTTPException(status_code=exc.status, detail=exc.detail)


def _is_uuid(value: str) -> bool:
    import uuid as _uuid
    try:
        _uuid.UUID(str(value))
        return True
    except ValueError:
        return False


@authority_session_router.post("/invites/{invite_id}/record")
def record_invite(invite_id: str, request: Request, body: dict = Body(...),
                  db: Session = Depends(get_db)):
    """The artifact recording an invite (FR-004), made readable by the person the invite names, so
    it shows in their Inbox. Asked by the inviter in their own Origin session, for an artifact they
    may share. The invitee is found from the address the invite went to, and only when that
    address belongs to a verified account; the answer is the same either way, so it says nothing
    about who holds an account. The grant is read alone, and lapses with the invite."""
    from origin.db import persons as db_persons
    from origin.models.authority_ledger import InviteAddress
    from origin.services import authority_ledger
    from origin.services import replica_store as rs

    person = _person(request, db)
    inv = _live_invite(db, invite_id)
    if str(inv.created_by or "") != person:
        raise HTTPException(status_code=404, detail="no live invite with this id that you made")
    artifact_id = body.get("artifact_id")
    if not isinstance(artifact_id, str) or not artifact_id:
        raise HTTPException(status_code=400, detail="artifact_id is the invite's record")
    if authority_ledger.reach(db).r.node(artifact_id) is None:
        raise HTTPException(status_code=409, detail="Origin has not yet seen this artifact; "
                            "try again shortly")
    if not _may_share(db, person, artifact_id):
        raise HTTPException(status_code=403, detail="you hold neither Share nor Admin on this")
    held = rs.get(db, rs.GRANTS, invite_settle.record_read_id(invite_id))
    if held is not None:
        if held.resource_id != artifact_id:
            raise HTTPException(status_code=409, detail="this invite is recorded already")
        return {"recorded": True}
    sent = db.get(InviteAddress, inv.grant_id) if inv.target_kind == "email" else None
    who = db_persons.get_by_email(db, sent.email) if sent is not None else None
    if who is not None and who.email_verified and str(who.id) != person:
        _append(db, person, {"kind": "grant", "grant_id": invite_settle.record_read_id(invite_id),
                             "grantee_id": str(who.id), "grantee_type": "user",
                             "resource_id": artifact_id, "actions": ["read"], "effect": "allow",
                             "state": "active", "expires_at": inv.expires_at, "target": None,
                             "max_claims": None})
    return {"recorded": True}


@authority_session_router.post("/invite-context")
def invite_context(request: Request, body: dict = Body(...), db: Session = Depends(get_db)):
    """What an invite is, for the person opening its link: shown only in a session, and carrying
    nothing that claims it."""
    from origin.services import core_invites
    from origin.services import replica_store as rs
    person = _person(request, db)
    token = body.get("token")
    core = core_invites.by_token(db, token) if isinstance(token, str) and token else None
    if core is not None:
        return _core_invite_view(db, person, core)
    inv = _invite_by_token(db, token)
    v = _grant_view(inv)
    state = v["state"]
    if state == "active":
        # A claimed invite stays active in the ledger; the page is told it is spent, and its
        # claimant that they accepted it, so neither is offered Accept again.
        if rs.count(db, rs.GRANTS, claimed_from=inv.grant_id, grantee_id=str(person)):
            state = "accepted"
        elif not invite_settle.pending(inv, rs.count(db, rs.GRANTS, claimed_from=inv.grant_id)):
            state = "spent"
    return {"invite_id": v["grant_id"], "resource_id": v["resource_id"],
            "actions": v["actions"], "expires_at": v["expires_at"], "state": state,
            "for_you": _for(db, person, inv), "address_verified": _verified(db, person)}


def _verified(db: Session, person: str) -> bool:
    """Is the signed-in person's own address verified? An invite is matched to a verified address
    alone, so the claim page asks for verification first when it is not."""
    from origin.services import authority_ledger
    ident = authority_ledger.reach(db).r.identity(person)
    return bool(ident and ident[1])


def _for_me(db: Session, person: str, inv) -> bool:
    """Can the person accept this invite in the app (FR-004)? It names their id or their verified
    address exactly. A domain invite still needs its mailed token."""
    return inv.target_kind in ("user_id", "email") and _for(db, person, inv)


def _live_invite(db: Session, invite_id: str):
    from origin.services.authority_ledger import unexpired
    inv = _held(db, invite_id)
    if (inv.grantee_type != "invite" or inv.state != "active" or inv.effect != "allow"
            or not unexpired(inv.expires_at)):
        raise HTTPException(status_code=404, detail="no live invite with this id")
    return inv


def _inviter(db: Session, person_id: str) -> str:
    """Who sent an invite, for its recipient: their display name, else their verified address, as
    the invite mail names them (an invite is sent only from a verified address); "" if neither."""
    from origin.services import authority_ledger
    name = _display_name(db, person_id)
    if name:
        return name
    email, verified = authority_ledger.reach(db).r.identity(str(person_id)) or ("", False)
    return email if verified and "@" in email else ""


@authority_session_router.get("/invites/incoming")
def incoming_invites(request: Request, db: Session = Depends(get_db)):
    """The live invites that name the signed-in person (their id, or their verified address), so
    the app shows them in their Inbox with Accept and Decline, and no email is needed (FR-004).
    Each says who sent it and with which actions. Origin keeps no name for what is shared (the
    name is only in the mail), so none is given here."""
    from origin.services import authority_ledger
    from origin.services import replica_store as rs
    from origin.services.authority_ledger import target_digest, unexpired
    person = _person(request, db)
    targets = [("user_id", target_digest("user_id", person))]
    email, verified = authority_ledger.reach(db).r.identity(person) or ("", False)
    if verified and "@" in email:
        targets.append(("email", target_digest("email", email)))
    out = []
    for kind, digest in targets:
        rows = rs.find(db, rs.GRANTS, grantee_type="invite", state="active", effect="allow",
                       target_kind=kind, target_digest=digest)
        for inv in rows:
            if not unexpired(inv.expires_at):
                continue
            if inv.max_claims is not None and (
                    rs.count(db, rs.GRANTS, claimed_from=inv.grant_id) >= inv.max_claims):
                continue
            v = _grant_view(inv)
            out.append({"invite_id": inv.grant_id, "resource_id": inv.resource_id,
                        "actions": v["actions"], "expires_at": v["expires_at"],
                        "from": _inviter(db, inv.created_by)})
    from origin.services import core_invites
    for row in core_invites.incoming(db, person):
        out.append({"invite_id": row.invite_id, "resource_id": row.resource_id,
                    "resource_name": row.resource_name, "actions": [], "expires_at": None,
                    "from": _inviter(db, row.inviter)})
    return {"invites": out}


#: The most people one names call asks after.
NAMES_MAX = 200


@authority_session_router.post("/invites/claimed/names")
def claimed_names(request: Request, body: dict = Body(default={}), db: Session = Depends(get_db)):
    """The names of the people among ``body.ids`` who claimed an invite the signed-in person made,
    so the share dialog names a member who joined by an invite: their display name, else their
    verified address, as an invite names its sender (`_inviter`). Anyone else is left out: Origin
    names a person only to someone they accepted an invite from."""
    from origin.models.authority_ledger import CoreInvite
    from origin.services import replica_store as rs
    person = _person(request, db)
    ids = body.get("ids")
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise HTTPException(status_code=400, detail="body.ids is a list of person ids")
    if len(ids) > NAMES_MAX:
        raise HTTPException(status_code=400, detail=f"at most {NAMES_MAX} ids at once")
    wanted = set(ids)
    claimed = {r.claimed_by for r in db.query(CoreInvite).filter(
        CoreInvite.inviter == person, CoreInvite.claimed_by.in_(wanted))}
    sent = [g.grant_id for g in rs.find(db, rs.GRANTS, grantee_type="invite", created_by=person)]
    claimed |= {g.grantee_id for g in rs.find(
        db, rs.GRANTS, grantee_type="user", among={"grantee_id": wanted, "claimed_from": sent})}
    names = {who: _inviter(db, who) for who in sorted(claimed)}
    return {"names": {who: name for who, name in names.items() if name}}


@authority_session_router.post("/invites/{invite_id}/accept")
def accept_invite(invite_id: str, request: Request, db: Session = Depends(get_db)):
    """The invite's target accepts it in the app (FR-004). It is the same claim as `/claim` (their
    own grant, no more than the invite carries, keeping its expiry), proven by their Origin
    session and the invite naming them rather than by the mailed token. It takes the same ledger
    path, so Mantle's feed applies it like any claim."""
    import uuid as _uuid

    from origin.services import authority_ledger, core_invites
    person = _person(request, db)
    core = core_invites.by_id(db, invite_id)
    if core is not None:
        return _core_claim(db, person, core)
    inv = _live_invite(db, invite_id)
    if not _for_me(db, person, inv):
        raise HTTPException(status_code=403, detail="this invite does not name you; an invite to "
                            "a domain is accepted from the link in its email")
    entry = {"kind": "grant", "grant_id": f"claim-{_uuid.uuid4()}", "grantee_id": str(person),
             "grantee_type": "user", "resource_id": inv.resource_id,
             "actions": [a for a in (inv.actions or "").split(",") if a], "effect": "allow",
             "state": "active", "expires_at": inv.expires_at, "target": None, "max_claims": None}
    receipt = _append(db, str(person), entry,
                      {"invite_id": inv.grant_id, "session": authority_ledger.SESSION_TARGETED})
    return {**receipt, "resource_id": inv.resource_id, "grant_id": entry["grant_id"]}


@authority_session_router.post("/invites/{invite_id}/decline")
def decline_invite(invite_id: str, request: Request, db: Session = Depends(get_db)):
    """The invite's target declines it (FR-004). The invite is retired, so no one can claim it, and
    its sender's sharing dialog shows it as declined."""
    from origin.services import core_invites
    person = _person(request, db)
    core = core_invites.by_id(db, invite_id)
    if core is not None:
        if not core_invites.names(db, person, core) or not core_invites.pending(core):
            raise HTTPException(status_code=403, detail="this invite does not name you")
        core_invites.decline(db, core)
        return {"invite_id": invite_id, "state": "retired"}
    inv = _live_invite(db, invite_id)
    if not _for_me(db, person, inv):
        raise HTTPException(status_code=403, detail="this invite does not name you")
    receipt = _append(db, str(person), _entry_from(inv, state="retired"))
    return receipt


@authority_session_router.post("/claim")
def session_claim(request: Request, body: dict = Body(...), db: Session = Depends(get_db)):
    """An invite claimed in the claimant's own Origin session from its token alone, as the web
    app's claim page holds it: Origin finds the live invite by the token's digest and makes the
    claim (the claimant's own grant, no more than the invite carries, keeping its expiry) by the
    ledger's claim rule. A token Origin does not know claims nothing (404)."""
    import uuid as _uuid

    from origin.services import authority_ledger

    from origin.services import core_invites

    person = _person(request, db)
    token = body.get("token")
    core = core_invites.by_token(db, token) if isinstance(token, str) and token else None
    if core is not None:
        return _core_claim(db, person, core, token)
    inv = _invite_by_token(db, token)
    if inv.state != "active" or inv.effect != "allow":
        raise HTTPException(status_code=404, detail="no live invite for this token")
    if not inv.target_kind:
        # An invite that names no one proves nothing about who holds its token (it may have
        # passed through Mantle): the session claims none (review 13, H1).
        raise HTTPException(status_code=403, detail="this invite names no one, so it is not "
                            "claimed here; ask its owner for an invite to your address")
    entry = {"kind": "grant", "grant_id": f"claim-{_uuid.uuid4()}", "grantee_id": str(person),
             "grantee_type": "user", "resource_id": inv.resource_id,
             "actions": [a for a in (inv.actions or "").split(",") if a], "effect": "allow",
             "state": "active", "expires_at": inv.expires_at, "target": None, "max_claims": None}
    try:
        receipt = authority_ledger.session_entry(db, str(person), entry,
                                                 {"invite_id": inv.grant_id, "token": token})
        return {**receipt, "resource_id": inv.resource_id, "grant_id": entry["grant_id"]}
    except authority_ledger.EntryRefused as exc:
        logger.warning("invite claim refused for %s: %s", person, exc)
        raise HTTPException(status_code=exc.status, detail=str(exc))


class SessionCORS(BaseHTTPMiddleware):
    """Answers the web app's preflight for the session route with credentials, and adds the
    credentialed CORS headers to its answers; any other origin gets no CORS headers here."""

    async def dispatch(self, request, call_next):
        if not request.url.path.startswith(PREFIX + "/"):
            return await call_next(request)
        origin = _origin_of(request.headers.get("origin", ""))
        allowed = origin is not None and origin in trusted_origins()
        if request.method == "OPTIONS" and request.headers.get("access-control-request-method"):
            if not allowed:
                return Response(status_code=403)
            return Response(status_code=204, headers=self._headers(origin, preflight=True))
        response = await call_next(request)
        if allowed:
            for k, v in self._headers(origin, preflight=False).items():
                response.headers[k] = v
        return response

    @staticmethod
    def _headers(origin: str, *, preflight: bool) -> dict:
        h = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true",
             "Vary": "Origin"}
        if preflight:
            h.update({"Access-Control-Allow-Methods": "GET, POST",
                      "Access-Control-Allow-Headers": f"content-type, {HEADER.lower()}",
                      "Access-Control-Max-Age": "600"})
        return h


@authority_session_router.post("/new-accounts-receive/backfill")
def new_accounts_backfill(request: Request, body: dict = Body(default={}),
                          db: Session = Depends(get_db)):
    """The dry run of giving existing accounts what "New accounts receive" lists, filed as one
    approval request on that collection (`services.new_accounts_backfill`)."""
    from origin.db import persons as db_persons
    from origin.services import decision_notes
    from origin.services import new_accounts_backfill as backfill

    person = _person(request, db)
    row = db_persons.get_by_id(db, person)
    name = str(getattr(row, "name", None) or getattr(row, "email", None) or person)
    try:
        return backfill.file(db, person, name, body.get("expires"))
    except backfill.BackfillRefused as e:
        raise HTTPException(status_code=e.status, detail=e.detail)
    except decision_notes.NoteRefused as e:
        raise HTTPException(status_code=e.status, detail=e.detail)


@authority_session_router.post("/new-accounts-receive/backfill/{req_id}/run")
def new_accounts_backfill_run(req_id: str, request: Request, db: Session = Depends(get_db)):
    """Run the approved backfill: one spend and one operator grant per step."""
    from origin.services import new_accounts_backfill as backfill

    person = _person(request, db)
    try:
        return backfill.run(db, person, req_id)
    except backfill.BackfillRefused as e:
        raise HTTPException(status_code=e.status, detail=e.detail)
