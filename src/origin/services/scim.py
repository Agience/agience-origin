"""SCIM 2.0 (RFC 7643, RFC 7644): an identity provider provisions people and groups into Origin.

The provider authenticates with a server credential the operator made with the `scim` scope:
`Authorization: Bearer <client_id>:<client_secret>`. The client id names the provider. A provider
sees and changes only what it provisioned: each person it made carries an identity of method
`scim` and provider `scim:<client_id>` (subject: the person's id), and each group carries the
provider's name. An existing account with the same address or user name is never taken over; the
create is refused as a uniqueness conflict, as Origin refuses linking on a matched address.

Deprovisioning (`active: false`, or DELETE) is `person_service.deprovision`: the account signs in
nowhere, its refresh tokens, sessions, agent approvals and job grants end, and every token issued
before then ends at every peer at its next poll of Origin's sign-in bounds. DELETE also drops the
provider's link, so the user is gone from the provider's view; the account and its data stay.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy.orm import Session

from origin.models.person import Person
from origin.models.person_identity import PersonIdentity
from origin.models.scim_group import ScimGroup, ScimGroupMember

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
CONFIG = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
RESOURCE_TYPE = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema"

#: The scope a server credential needs to provision.
SCOPE = "scim"
METHOD = "scim"
MAX_RESULTS = 200
#: A verified bearer is reused this long without its bcrypt check; the credential's row (active,
#: scope) is read on every request, so turning it off takes effect at once.
VERIFIED_FOR_S = 60.0


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: Optional[str] = None):
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type

    def body(self) -> dict:
        out = {"schemas": [ERROR], "status": str(self.status), "detail": self.detail}
        if self.scim_type:
            out["scimType"] = self.scim_type
        return out


def provider_of(client_id: str) -> str:
    return f"scim:{client_id}"


# -- the provider's credential ----------------------------------------------------------------------

_verified: dict[str, tuple[str, float]] = {}
_verified_lock = threading.Lock()


def split_bearer(header: Optional[str]) -> tuple[str, str]:
    """(client_id, secret) from `Bearer <client_id>:<secret>`; a ScimError 401 otherwise."""
    scheme, _, token = (header or "").partition(" ")
    if scheme.lower() != "bearer" or ":" not in token.strip():
        raise ScimError(401, "a bearer credential <client_id>:<secret> is required")
    client_id, _, secret = token.strip().rpartition(":")
    if not client_id or not secret:
        raise ScimError(401, "a bearer credential <client_id>:<secret> is required")
    return client_id, secret


def credential_row(db: Session, client_id: str):
    """The active server credential `client_id` with the `scim` scope; a ScimError 401 otherwise."""
    from origin.db import server_credentials
    row = server_credentials.get_by_client_id(db, client_id)
    if row is None or not row.is_active or SCOPE not in (row.scopes or []):
        raise ScimError(401, "unknown, inactive or not a SCIM credential")
    return row


def remembered(header: str, client_id: str) -> bool:
    key = hashlib.sha256(header.encode()).hexdigest()
    with _verified_lock:
        hit = _verified.get(key)
        return bool(hit and hit[0] == client_id and hit[1] > time.monotonic())


def remember(header: str, client_id: str) -> None:
    key = hashlib.sha256(header.encode()).hexdigest()
    with _verified_lock:
        _verified[key] = (client_id, time.monotonic() + VERIFIED_FOR_S)


def forget_verified() -> None:
    with _verified_lock:
        _verified.clear()


# -- users ------------------------------------------------------------------------------------------

def _iso(t: Optional[datetime]) -> Optional[str]:
    if t is None:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).isoformat()


def _link(db: Session, provider: str, person_id) -> Optional[PersonIdentity]:
    return (db.query(PersonIdentity)
            .filter(PersonIdentity.method == METHOD, PersonIdentity.provider == provider,
                    PersonIdentity.person_id == _uuid(person_id))
            .one_or_none())


def _profile(link: Optional[PersonIdentity]) -> dict:
    try:
        got = json.loads(link.proof or "{}") if link is not None else {}
    except ValueError:
        got = {}
    return got if isinstance(got, dict) else {}


def _uuid(value) -> Optional[uuid.UUID]:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def managed_person(db: Session, provider: str, person_id: str) -> tuple[Person, PersonIdentity]:
    """The person `person_id` and the provider's link to them; a ScimError 404 when the provider did
    not provision them."""
    pid = _uuid(person_id)
    link = _link(db, provider, pid) if pid else None
    person = db.get(Person, pid) if link is not None else None
    if person is None:
        raise ScimError(404, f"User {person_id} not found")
    return person, link


def user_resource(db: Session, person: Person, link: PersonIdentity, base: str) -> dict:
    prof = _profile(link)
    name = dict(prof.get("name") or {})
    name.setdefault("formatted", person.name or "")
    out: dict[str, Any] = {
        "schemas": [USER],
        "id": str(person.id),
        "userName": person.username or person.email or "",
        "name": name,
        "displayName": prof.get("displayName") or person.name or "",
        "active": person.deactivated_at is None,
        "emails": ([{"value": person.email, "primary": True, "type": "work"}] if person.email else []),
        "groups": [{"value": str(g.id), "display": g.display_name}
                   for g in db.query(ScimGroup).join(ScimGroupMember, ScimGroupMember.group_id == ScimGroup.id)
                   .filter(ScimGroupMember.person_id == person.id, ScimGroup.provider == link.provider).all()],
        "meta": {"resourceType": "User", "created": _iso(person.created_time),
                 "lastModified": _iso(person.modified_time), "location": f"{base}/Users/{person.id}"},
    }
    if prof.get("externalId"):
        out["externalId"] = prof["externalId"]
    return out


def _truthy(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


def _primary_email(body: dict) -> Optional[str]:
    emails = body.get("emails") or []
    if isinstance(emails, list):
        good = [e for e in emails if isinstance(e, dict) and isinstance(e.get("value"), str) and e["value"].strip()]
        pick = next((e for e in good if e.get("primary")), None) or next(iter(good), None)
        if pick:
            return pick["value"].strip()
    user = body.get("userName")
    return user.strip() if isinstance(user, str) and "@" in user else None


def _formatted(name: dict, fallback: str) -> str:
    if isinstance(name.get("formatted"), str) and name["formatted"].strip():
        return name["formatted"].strip()
    parts = [name.get(k) for k in ("givenName", "middleName", "familyName")]
    joined = " ".join(p.strip() for p in parts if isinstance(p, str) and p.strip())
    return joined or fallback


def _fields(body: dict) -> tuple[dict, dict]:
    """(person fields, profile) from a SCIM user body."""
    user = body.get("userName")
    if not isinstance(user, str) or not user.strip():
        raise ScimError(400, "userName is required", "invalidValue")
    user = user.strip()
    name = body.get("name") if isinstance(body.get("name"), dict) else {}
    display = body.get("displayName") if isinstance(body.get("displayName"), str) else ""
    fields = {"username": user, "email": _primary_email(body),
              "name": _formatted(name, display.strip() or user)}
    profile = {"name": {k: v for k, v in name.items() if isinstance(v, str)}}
    if display.strip():
        profile["displayName"] = display.strip()
    if isinstance(body.get("externalId"), str) and body["externalId"].strip():
        profile["externalId"] = body["externalId"].strip()
    return fields, profile


def _clash(db: Session, fields: dict, person_id=None) -> None:
    from origin.db import persons
    for key, find in (("username", persons.get_by_username), ("email", persons.get_by_email)):
        value = fields.get(key)
        other = find(db, value) if value else None
        if other is not None and (person_id is None or str(other.id) != str(person_id)):
            raise ScimError(409, f"a person with that {'userName' if key == 'username' else 'email'} "
                                 "already exists", "uniqueness")


def create_user(db: Session, provider: str, body: dict, base: str) -> dict:
    from origin.db import person_identities, persons
    fields, profile = _fields(body)
    _clash(db, fields)
    person = persons.create(db, {**fields, "email_verified": bool(fields.get("email"))})
    person_identities.add(db, person_id=person.id, method=METHOD, provider=provider,
                          subject=str(person.id), verified=True, proof=json.dumps(profile, sort_keys=True))
    db.flush()
    if "active" in body and not _truthy(body["active"]):
        _set_active(db, person, False)
    db.commit()
    db.refresh(person)
    return user_resource(db, person, _link(db, provider, person.id), base)


def _set_active(db: Session, person: Person, active: bool) -> None:
    from origin.services import person_service
    if active and person.deactivated_at is not None:
        person_service.reactivate(db, str(person.id))
    elif not active and person.deactivated_at is None:
        person_service.deprovision(db, str(person.id), "deprovisioned by the identity provider (SCIM)")


def replace_user(db: Session, provider: str, person_id: str, body: dict, base: str) -> dict:
    person, link = managed_person(db, provider, person_id)
    fields, profile = _fields(body)
    _clash(db, fields, person.id)
    _apply(db, person, link, fields, profile)
    if "active" in body:
        _set_active(db, person, _truthy(body["active"]))
    db.commit()
    db.refresh(person)
    return user_resource(db, person, link, base)


def _apply(db: Session, person: Person, link: PersonIdentity, fields: dict, profile: dict) -> None:
    for key, value in fields.items():
        if key == "email" and value != person.email:
            person.email_verified = bool(value)
        setattr(person, key, value)
    link.proof = json.dumps(profile, sort_keys=True)
    db.flush()


_EMAIL_PATH = re.compile(r'^emails(\[.*\])?(\.value)?$', re.I)


def patch_user(db: Session, provider: str, person_id: str, body: dict, base: str) -> dict:
    """PatchOp on a user: add and replace of userName, name (and its parts), displayName,
    externalId, emails and active; remove of externalId and displayName. Paths and values in the
    forms providers send, `active` as a boolean or "True"/"False"."""
    person, link = managed_person(db, provider, person_id)
    current = user_resource(db, person, link, base)
    draft = {k: current.get(k) for k in ("userName", "name", "displayName", "externalId", "emails")}
    active: Optional[bool] = None
    touched = False
    parts_changed = False
    for op in _ops(body):
        kind, path, value = op
        if kind == "remove":
            if path in ("externalId", "displayName"):
                draft.pop(path, None)
                touched = True
                continue
            raise ScimError(400, f"remove is not supported for {path!r}", "noTarget")
        if not path:
            if not isinstance(value, dict):
                raise ScimError(400, "an operation with no path needs an object value", "invalidValue")
            items = list(value.items())
        else:
            items = [(path, value)]
        for key, val in items:
            low = key.lower()
            touched = touched or low != "active"
            if low == "active":
                active = _truthy(val)
            elif low == "username":
                draft["userName"] = val
            elif low == "displayname":
                draft["displayName"] = val
            elif low == "externalid":
                draft["externalId"] = val
            elif low == "name":
                if not isinstance(val, dict):
                    raise ScimError(400, "name takes an object", "invalidValue")
                parts_changed = parts_changed or "formatted" not in val
                draft["name"] = {**(draft.get("name") or {}), **val}
            elif low.startswith("name."):
                part = key.split(".", 1)[1]
                parts_changed = parts_changed or part != "formatted"
                draft["name"] = {**(draft.get("name") or {}), part: val}
            elif _EMAIL_PATH.match(key):
                draft["emails"] = (val if isinstance(val, list)
                                   else [{"value": val, "primary": True, "type": "work"}])
            else:
                raise ScimError(400, f"unsupported path {key!r}", "invalidPath")
    if touched:
        name = dict(draft.get("name") or {})
        if parts_changed and name.get("formatted") == (current.get("name") or {}).get("formatted"):
            name.pop("formatted", None)    # the parts changed and the formatted name did not: it follows them
        fields, profile = _fields({**{k: v for k, v in draft.items() if v is not None}, "name": name})
        _clash(db, fields, person.id)
        _apply(db, person, link, fields, profile)
    if active is not None:
        _set_active(db, person, active)
    db.commit()
    db.refresh(person)
    return user_resource(db, person, link, base)


def delete_user(db: Session, provider: str, person_id: str) -> None:
    person, link = managed_person(db, provider, person_id)
    _set_active(db, person, False)
    db.query(ScimGroupMember).filter(
        ScimGroupMember.person_id == person.id,
        ScimGroupMember.group_id.in_(db.query(ScimGroup.id).filter(ScimGroup.provider == provider))
    ).delete(synchronize_session=False)
    db.delete(link)
    db.commit()


# -- groups -----------------------------------------------------------------------------------------

def managed_group(db: Session, provider: str, group_id: str) -> ScimGroup:
    gid = _uuid(group_id)
    group = db.get(ScimGroup, gid) if gid else None
    if group is None or group.provider != provider:
        raise ScimError(404, f"Group {group_id} not found")
    return group


def group_resource(db: Session, group: ScimGroup, base: str) -> dict:
    members = (db.query(Person).join(ScimGroupMember, ScimGroupMember.person_id == Person.id)
               .filter(ScimGroupMember.group_id == group.id).all())
    out = {
        "schemas": [GROUP],
        "id": str(group.id),
        "displayName": group.display_name,
        "members": [{"value": str(p.id), "display": p.username or p.email or "",
                     "$ref": f"{base}/Users/{p.id}"} for p in members],
        "meta": {"resourceType": "Group", "created": _iso(group.created_time),
                 "lastModified": _iso(group.modified_time), "location": f"{base}/Groups/{group.id}"},
    }
    if group.external_id:
        out["externalId"] = group.external_id
    return out


def _member_ids(db: Session, provider: str, members) -> list[uuid.UUID]:
    """The person ids a members value names; each must be a person the provider provisioned."""
    if members is None:
        return []
    if not isinstance(members, list):
        raise ScimError(400, "members takes a list", "invalidValue")
    out = []
    for m in members:
        value = m.get("value") if isinstance(m, dict) else None
        person, _ = managed_person(db, provider, value) if value else (None, None)
        if person is None:
            raise ScimError(400, "each member needs a value", "invalidValue")
        out.append(person.id)
    return out


def _set_members(db: Session, group: ScimGroup, ids) -> None:
    db.query(ScimGroupMember).filter(ScimGroupMember.group_id == group.id).delete(synchronize_session=False)
    for pid in dict.fromkeys(ids):
        db.add(ScimGroupMember(group_id=group.id, person_id=pid))


def _group_name(db: Session, provider: str, name, group_id=None) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ScimError(400, "displayName is required", "invalidValue")
    other = (db.query(ScimGroup).filter(ScimGroup.provider == provider,
                                        ScimGroup.display_name == name.strip()).one_or_none())
    if other is not None and (group_id is None or other.id != group_id):
        raise ScimError(409, "a group with that displayName already exists", "uniqueness")
    return name.strip()


def create_group(db: Session, provider: str, body: dict, base: str) -> dict:
    name = _group_name(db, provider, body.get("displayName"))
    ids = _member_ids(db, provider, body.get("members"))
    ext = body.get("externalId") if isinstance(body.get("externalId"), str) else None
    group = ScimGroup(provider=provider, display_name=name, external_id=ext)
    db.add(group)
    db.flush()
    _set_members(db, group, ids)
    db.commit()
    db.refresh(group)
    return group_resource(db, group, base)


def replace_group(db: Session, provider: str, group_id: str, body: dict, base: str) -> dict:
    group = managed_group(db, provider, group_id)
    group.display_name = _group_name(db, provider, body.get("displayName"), group.id)
    if "externalId" in body:
        group.external_id = body.get("externalId") if isinstance(body.get("externalId"), str) else None
    _set_members(db, group, _member_ids(db, provider, body.get("members")))
    group.modified_time = datetime.now(timezone.utc)
    db.commit()
    db.refresh(group)
    return group_resource(db, group, base)


_MEMBER_FILTER = re.compile(r'^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$', re.I)


def patch_group(db: Session, provider: str, group_id: str, body: dict, base: str) -> dict:
    """PatchOp on a group: add, remove and replace of members (a list, or one member by
    `members[value eq "<id>"]`), replace of displayName and externalId."""
    group = managed_group(db, provider, group_id)
    have = [m.person_id for m in db.query(ScimGroupMember).filter(ScimGroupMember.group_id == group.id).all()]
    for kind, path, value in _ops(body):
        low = (path or "").lower()
        one = _MEMBER_FILTER.match(path or "")
        if not path and kind in ("add", "replace") and isinstance(value, dict):
            for key, val in value.items():
                if key.lower() == "displayname":
                    group.display_name = _group_name(db, provider, val, group.id)
                elif key.lower() == "externalid":
                    group.external_id = val if isinstance(val, str) else None
                elif key.lower() == "members":
                    ids = _member_ids(db, provider, val)
                    have = ids if kind == "replace" else have + ids
                else:
                    raise ScimError(400, f"unsupported attribute {key!r}", "invalidPath")
        elif low == "displayname" and kind in ("add", "replace"):
            group.display_name = _group_name(db, provider, value, group.id)
        elif low == "externalid":
            group.external_id = value if kind != "remove" and isinstance(value, str) else None
        elif low == "members" and kind == "add":
            have = have + _member_ids(db, provider, value)
        elif low == "members" and kind == "replace":
            have = _member_ids(db, provider, value)
        elif low == "members" and kind == "remove":
            gone = set(_member_ids(db, provider, value)) if value is not None else set(have)
            have = [p for p in have if p not in gone]
        elif one and kind == "remove":
            target = _uuid(one.group(1))
            have = [p for p in have if p != target]
        else:
            raise ScimError(400, f"unsupported operation {kind} {path!r}", "invalidPath")
    _set_members(db, group, have)
    group.modified_time = datetime.now(timezone.utc)
    db.commit()
    db.refresh(group)
    return group_resource(db, group, base)


def delete_group(db: Session, provider: str, group_id: str) -> None:
    group = managed_group(db, provider, group_id)
    db.query(ScimGroupMember).filter(ScimGroupMember.group_id == group.id).delete(synchronize_session=False)
    db.delete(group)
    db.commit()


# -- patch operations, filters and lists ------------------------------------------------------------

def _ops(body: dict) -> list[tuple[str, Optional[str], Any]]:
    if not isinstance(body, dict) or PATCH not in (body.get("schemas") or []):
        raise ScimError(400, f"a PatchOp body names {PATCH}", "invalidSyntax")
    ops = body.get("Operations") or body.get("operations")
    if not isinstance(ops, list) or not ops:
        raise ScimError(400, "Operations is required", "invalidSyntax")
    out = []
    for op in ops:
        kind = str((op or {}).get("op", "")).lower()
        if kind not in ("add", "replace", "remove"):
            raise ScimError(400, f"unknown op {op.get('op')!r}", "invalidSyntax")
        path = op.get("path")
        out.append((kind, path if isinstance(path, str) and path.strip() else None, op.get("value")))
    return out


_FILTER = re.compile(r'^\s*([A-Za-z][\w.]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$', re.I)

#: The attributes a filter may compare, per resource, to the column or reader that answers it.
USER_FILTERS = ("username", "externalid", "emails.value", "emails", "id")
GROUP_FILTERS = ("displayname", "externalid", "id")


def parse_filter(text: Optional[str], allowed) -> Optional[tuple[str, str]]:
    """(attribute, value) from `attr eq "value"`; None for no filter; a ScimError otherwise."""
    if text is None or not text.strip():
        return None
    m = _FILTER.match(text)
    if not m or m.group(1).lower() not in allowed:
        raise ScimError(400, f"unsupported filter {text!r}: only <attribute> eq \"value\" on "
                             f"{', '.join(allowed)}", "invalidFilter")
    return m.group(1).lower(), m.group(2).replace('\\"', '"')


def page(start: Optional[int], count: Optional[int]) -> tuple[int, int]:
    start = max(1, int(start or 1))
    count = MAX_RESULTS if count is None else max(0, min(int(count), MAX_RESULTS))
    return start, count


def list_users(db: Session, provider: str, flt: Optional[str], start, count, base: str) -> dict:
    where = parse_filter(flt, USER_FILTERS)
    links = db.query(PersonIdentity).filter(PersonIdentity.method == METHOD,
                                            PersonIdentity.provider == provider).all()
    people = []
    for link in links:
        person = db.get(Person, link.person_id)
        if person is None:
            continue
        if where:
            attr, value = where
            seen = {"username": [person.username or person.email or ""], "id": [str(person.id)],
                    "externalid": [_profile(link).get("externalId") or ""],
                    "emails.value": [person.email or ""], "emails": [person.email or ""]}[attr]
            if not any(s.lower() == value.lower() if attr != "id" else s == value for s in seen):
                continue
        people.append((person, link))
    people.sort(key=lambda pl: (pl[0].created_time or datetime.min.replace(tzinfo=timezone.utc), str(pl[0].id)))
    return _list([user_resource(db, p, link, base) for p, link in people], start, count)


def list_groups(db: Session, provider: str, flt: Optional[str], start, count, base: str,
                excluded: Optional[str] = None) -> dict:
    where = parse_filter(flt, GROUP_FILTERS)
    q = db.query(ScimGroup).filter(ScimGroup.provider == provider)
    if where:
        attr, value = where
        q = q.filter({"displayname": ScimGroup.display_name, "externalid": ScimGroup.external_id,
                      "id": ScimGroup.id}[attr] == (_uuid(value) if attr == "id" else value))
    rows = q.order_by(ScimGroup.created_time, ScimGroup.id).all()
    out = [group_resource(db, g, base) for g in rows]
    if excluded and "members" in [a.strip().lower() for a in excluded.split(",")]:
        for g in out:
            g.pop("members", None)
    return _list(out, start, count)


def _list(resources: list, start, count) -> dict:
    start, count = page(start, count)
    shown = resources[start - 1:start - 1 + count]
    return {"schemas": [LIST], "totalResults": len(resources), "startIndex": start,
            "itemsPerPage": len(shown), "Resources": shown}


# -- discovery --------------------------------------------------------------------------------------

def service_provider_config(base: str) -> dict:
    return {
        "schemas": [CONFIG],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_RESULTS},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{
            "type": "oauthbearertoken", "name": "Bearer credential", "primary": True,
            "description": "A server credential with the scim scope, sent as Bearer <client_id>:<secret>",
        }],
        "meta": {"resourceType": "ServiceProviderConfig", "location": f"{base}/ServiceProviderConfig"},
    }


def resource_types(base: str) -> list:
    return [
        {"schemas": [RESOURCE_TYPE], "id": "User", "name": "User", "endpoint": "/Users", "schema": USER,
         "meta": {"resourceType": "ResourceType", "location": f"{base}/ResourceTypes/User"}},
        {"schemas": [RESOURCE_TYPE], "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": GROUP,
         "meta": {"resourceType": "ResourceType", "location": f"{base}/ResourceTypes/Group"}},
    ]


def _attr(name, kind="string", **more) -> dict:
    return {"name": name, "type": kind, "multiValued": False, "required": False, "caseExact": False,
            "mutability": "readWrite", "returned": "default", "uniqueness": "none", **more}


def schemas(base: str) -> list:
    return [
        {"schemas": [SCHEMA], "id": USER, "name": "User", "description": "A person",
         "attributes": [
             _attr("userName", required=True, uniqueness="server"),
             _attr("name", "complex", subAttributes=[_attr(n) for n in
                                                     ("formatted", "givenName", "middleName", "familyName")]),
             _attr("displayName"),
             _attr("active", "boolean"),
             {**_attr("emails", "complex", subAttributes=[_attr("value"), _attr("type"), _attr("primary", "boolean")]),
              "multiValued": True},
             {**_attr("groups", "complex", subAttributes=[_attr("value"), _attr("display")]),
              "multiValued": True, "mutability": "readOnly"},
         ],
         "meta": {"resourceType": "Schema", "location": f"{base}/Schemas/{USER}"}},
        {"schemas": [SCHEMA], "id": GROUP, "name": "Group", "description": "A group of people",
         "attributes": [
             _attr("displayName", required=True, uniqueness="server"),
             {**_attr("members", "complex", subAttributes=[_attr("value"), _attr("display")]),
              "multiValued": True},
         ],
         "meta": {"resourceType": "Schema", "location": f"{base}/Schemas/{GROUP}"}},
    ]
