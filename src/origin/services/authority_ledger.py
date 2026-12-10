"""The authority ledger: Origin co-signs each change to reach, after checking it itself.

Mantle owns and serves grants. A change that affects who reaches what counts at Origin (for key
release) only once Origin has

  1. verified the acting person's own credential (`share_credentials.verify_share_credential`);
  2. checked, against its own replica, that this person may make the change (the shared rules,
     `prism.trust.rules`, over the reach rules of `prism.trust.reach`); and
  3. appended the entry, hash-chained to the one before, and co-signed it with Origin's key.

The replica (`authority_nodes`, `authority_grants`, `authority_edges`, `authority_roots`) is
written only here, by applying an appended entry, so it holds only co-signed entries.

The entry kinds and their bodies (structure only; any other field is refused):

    grant        {grant_id, grantee_id, grantee_type, resource_id, actions[], effect, state,
                  expires_at, target, max_claims}   the state after a change; `target` is an
                                                    invite's {kind, digest} or null
    edge.add     {src, dst, origin, propagate}      a containment edge; propagate null = all
    edge.remove  {src, dst}
    root         {principal_id, root_id}            a key principal and its origin root

Ids Origin has seen. Every id the replica knows is a node, recorded with who brought it into
being. An id Origin has not seen comes into being only by its own creation: a `root` entry (a new
key principal) or a creation edge (`edge.add` with `origin`), submitted by its creator. A person's
id comes into being only by that person's own `root`, and a creation edge never names one. A grant
naming an unseen resource, and an edge naming an unseen collection or (for secondary containment)
an unseen member, is refused.

Who may make each change (the actor is the credential's subject):

  * grant, created or widened: admin held directly on the resource for a direct grant or any
    change to one, share or admin for an invite (`grants_router`, `grant_service.can_share` /
    `can_admin`), and no wider than the actor holds there (`clamp_grant_to_issuer`, allow grants
    only). Or the creator's base case: the actor brought the resource into being and every grant
    on it is the actor's. Or an invite claim, below.
  * grant, narrowed: the grantee may give up their own grant; a grant on a resource being deleted
    is retired (`deleted`) by anyone who may delete the resource, its issuer or an admin; an
    invite is closed by its issuer or an admin, or by anyone once Origin's own count shows it
    spent (its claimant's write, which records what Origin already enforces).
  * An invite's target and claim limit never change after it is made.
  * An invite claim: a user grant for the actor, whose submission carries the claim token as
    proof. Origin checks `sha256(token)` against the invite's grantee (the token hash), the
    invite's target against the actor's own identity (their id, or their verified email or its
    domain), its live state and expiry, and its claim limit counted in the replica; the grant
    takes no more than the invite's actions and keeps its expiry. The token is not stored.
  * edge.add: create or add reaching the collection (`check_access` walks up the origin chain).
    An existing edge is narrowed on the same right; widening one (more actions conducted) needs
    admin held on the collection. A member has one creation edge, ever: a move is secondary
    containment.
  * edge.remove: a secondary edge by evict (or admin) on the collection, or delete reaching the
    member; a creation edge, which deletes the member at Origin, only by delete reaching the
    member or admin on the collection (review 15).
  * root: the principal's own creator, or the person themselves; Origin's walk must give the
    same root.
  * A background delegation makes no change of its own (review 16): no grant, edge or root,
    no narrowing or retirement. It restates what Origin holds, or re-submits Mantle's withdrawal
    of a secondary edge within the collections its job grant lists.
  * A compensating entry (`compensates=N`) withdraws entry N, made by the same actor, while it is
    still the latest change to that row: an added edge is removed, a put grant retired. Mantle
    sends one when the write the entry was for did not commit.

A bootstrap entry (`bootstrap=True`) is accepted only on the operator's dedicated bootstrap
credential (`verify_bootstrap_credential`), skips the authority rules, and records no creator, so
the base case never opens on what it co-signs.

An entry that would not change the replica is answered `unchanged`, with the co-signature of the
entry that last set that state, and nothing is appended: resubmitting is safe.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import json
import re
import secrets
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from origin.models.authority_ledger import (
    AuthorityBatch,
    AuthorityBootstrapWindow, AuthorityEdge, AuthorityEntry, AuthorityGrant, AuthorityNode,
    AuthorityRoot, AuthoritySigningKey,
)
from origin.services.authority_reach import ACTIONS, Grant, Mask, MemoryReplica, Reach, unexpired

logger = logging.getLogger(__name__)

from prism.trust.ledger import GENESIS  # noqa: E402  (one name both repos read, review 17)

#: How long after an entry its actor may withdraw it as a write that did not commit.
COMPENSATION_WINDOW_SECONDS = 60
from prism.trust.ledger import LEDGER_VERSION  # noqa: E402

#: The scope of the operator's bootstrap credential, and its longest life.
BOOTSTRAP_SCOPE = "authority.bootstrap"
MAX_BOOTSTRAP_MINUTES = 60


# -- the body and the rules (shared) --------------------------------------------------------------

from prism.trust.rules import (  # noqa: E402,F401  (the rules every co-signer decides by)
    entry_hash,
    ROOT_FRESHNESS_MINUTES, _MAX_ID, _ACTIVE, EntryRefused, _FIELDS, KINDS, LINK_STATES, _OPTIONAL,
    TARGET_KINDS, canonical, _id, _actions, _canonical_time, normalise, _JOB_NAME,
    JOB_GRANT_MAX_DAYS, KEY_MAX_DAYS, TIMER_JOB_PREFIX, RUN_JOB_PREFIX, RUN_GRANT_MAX_MINUTES,
    AGENT_WINDOW_PREFIX, AGENT_WINDOW_MAX_DAYS, AGENT_WINDOW_ACTIONS, is_agent_window_job,
    is_reach_job, body_digest, Context, _grant_from_body, _structure, _confers, parse_time,
    _later, _widens, _seen, _same_mask, _creation_grant, _reached_actions, SESSION_TARGETED,
    is_invite_target, _target_or_none, _claim, _retires_unchanged, MANTLE_HELD, ORIGIN_SESSION,
    SESSION_ONLY, _session_only, _held_grant_allowed, _known_server, _grantee_exists,
    ARTIFACT_GRANTEE, ARTIFACT_ACTIONS, _decide_artifact_grant, _decide_grant, _wider_mask,
    _decide_edge_add, _decide_edge_remove, _IDENTITY_NS, memory_collection_id,
    _derived_for_another, _decide_root, _decide_retired_drop_key, _decide_root_retire,
    _job_scope, _admin_and_read, ORIGIN_PAGE, _decide_job_grant, _decide_key, LINK_CLAIM,
    LINK_STEP_UPS, _decide_link, _DECIDE, _conducts_existing_link, link_mask, NON_PERSON_CUSTODY_JOB,
    platform_principals, _a_root, _decide_narrowed, _decide_persona, _operator_only,
    _decide_operator, new_accounts_receive_id, new_account_ceiling_id, _new_account_ceiling,
    _new_account_actions, _new_account_list, _new_account_grant, DEFINITIONS_ACTIONS,
    platform_operators_id, _definitions_target, _definitions_grant, _structure_key, History as
    _RulesHistory, Platform as _RulesPlatform, _history, _platform, install_history,
    install_platform,
)


def entries_digest(entries: list) -> str:
    """SHA-256 of the canonical entries list, as sent: what Mantle's service token for a bootstrap
    call names. Taken over the list as given, so a malformed entry in it is still named."""
    return hashlib.sha256(canonical(entries).encode("utf-8")).hexdigest()


def proof_digest(proof: Optional[dict]) -> Optional[str]:
    if not proof:
        return None
    return hashlib.sha256(canonical(proof).encode("utf-8")).hexdigest()


from prism.trust.ledger import target_digest  # noqa: E402,F401  (shared, review 17)


# -- the replica over Origin's tables -----------------------------------------------------------

def _grant_of(row: AuthorityGrant) -> Grant:
    return Grant(id=row.grant_id, grantee_id=row.grantee_id, grantee_type=row.grantee_type,
                 resource_id=row.resource_id,
                 actions=frozenset(a for a in (row.actions or "").split(",") if a),
                 effect=row.effect, state=row.state, expires_at=row.expires_at,
                 created_by=row.created_by or "", target_kind=row.target_kind,
                 target_digest=row.target_digest, max_claims=row.max_claims,
                 claimed_from=row.claimed_from, name=row.name)


def _prop_load(text: Optional[str]):
    return None if text is None else json.loads(text)


class SqlReplica:
    def __init__(self, db: Session) -> None:
        self.db = db

    def grants_held_by(self, grantee_id):
        return [_grant_of(r) for r in
                self.db.query(AuthorityGrant).filter(AuthorityGrant.grantee_id == grantee_id)]

    def grants_on(self, resource_id):
        return [_grant_of(r) for r in
                self.db.query(AuthorityGrant).filter(AuthorityGrant.resource_id == resource_id)]

    def grants_held_by_on(self, grantee_id, resource_ids):
        """`grants_held_by` cut to the grants on `resource_ids`: what one reach verdict reads."""
        ids = sorted({str(i) for i in resource_ids})
        out = []
        for at in range(0, len(ids), 500):
            out += [_grant_of(r) for r in self.db.query(AuthorityGrant).filter(
                AuthorityGrant.grantee_id == grantee_id,
                AuthorityGrant.resource_id.in_(ids[at:at + 500]))]
        return out

    def grants_held_count(self, grantee_id):
        return (self.db.query(func.count(AuthorityGrant.grant_id))
                .filter(AuthorityGrant.grantee_id == grantee_id).scalar() or 0)

    def grant(self, grant_id):
        row = self.db.get(AuthorityGrant, grant_id)
        return _grant_of(row) if row else None

    def origin_parents(self, node_id):
        rows = (self.db.query(AuthorityEdge)
                .filter(AuthorityEdge.dst == node_id, AuthorityEdge.origin.is_(True))
                .order_by(AuthorityEdge.src).all())
        return [(r.src, _prop_load(r.propagate)) for r in rows]

    def parents(self, node_id):
        """Every edge into `node_id`, the creation edge or any other: `(src, propagate)`."""
        rows = (self.db.query(AuthorityEdge).filter(AuthorityEdge.dst == node_id)
                .order_by(AuthorityEdge.src).all())
        return [(r.src, _prop_load(r.propagate)) for r in rows]

    def parents_many(self, node_ids):
        """`parents` for many nodes in one read, each edge marked creation or not:
        `{dst: [(src, propagate, origin)]}`, each list in `src` order. A node with no edge in is
        absent."""
        ids = list(dict.fromkeys(str(i) for i in node_ids))
        out: Dict[str, List[Tuple[str, Any, bool]]] = {}
        for at in range(0, len(ids), 500):
            rows = (self.db.query(AuthorityEdge)
                    .filter(AuthorityEdge.dst.in_(ids[at:at + 500]))
                    .order_by(AuthorityEdge.dst, AuthorityEdge.src).all())
            for r in rows:
                out.setdefault(r.dst, []).append((r.src, _prop_load(r.propagate), bool(r.origin)))
        return out

    def origin_children(self, node_id):
        rows = (self.db.query(AuthorityEdge.dst)
                .filter(AuthorityEdge.src == node_id, AuthorityEdge.origin.is_(True))
                .order_by(AuthorityEdge.dst).all())
        return [r[0] for r in rows]

    def children(self, node_id):
        """Every edge out of `node_id`, the creation edges and the links: `(dst, propagate)`."""
        rows = (self.db.query(AuthorityEdge).filter(AuthorityEdge.src == node_id)
                .order_by(AuthorityEdge.dst).all())
        return [(r.dst, _prop_load(r.propagate)) for r in rows]

    def origin_added_by(self, node_id):
        row = (self.db.query(AuthorityEdge)
               .filter(AuthorityEdge.dst == node_id, AuthorityEdge.origin.is_(True))
               .order_by(AuthorityEdge.src).first())
        return row.added_by if row is not None else None

    def edge(self, src, dst):
        row = self.db.get(AuthorityEdge, (src, dst))
        if row is None:
            return None
        return {"origin": bool(row.origin), "propagate": _prop_load(row.propagate)}

    def has_edges(self, node_id):
        q = self.db.query(AuthorityEdge)
        return (q.filter(AuthorityEdge.src == node_id).first() is not None
                or q.filter(AuthorityEdge.dst == node_id).first() is not None)

    def has_members(self, node_id):
        return self.db.query(AuthorityEdge).filter(AuthorityEdge.src == node_id).first() \
            is not None

    def root_entry(self, principal_id):
        row = self.db.get(AuthorityRoot, principal_id)
        if row is None:
            return None
        return {"root_id": row.root_id, "registered_by": row.registered_by}

    def node(self, node_id):
        row = self.db.get(AuthorityNode, node_id)
        if row is None:
            return None
        return _node_view(row.created_by, row.member, row.part_removed_seq,
                          row.confirmed_empty_seq)

    def _person(self, node_id):
        from origin.models.person import Person
        try:
            pid = uuid.UUID(str(node_id))
        except (ValueError, TypeError):
            return None
        return self.db.get(Person, pid)

    def is_person(self, node_id):
        return self._person(node_id) is not None

    def identity(self, subject):
        p = self._person(subject)
        if p is None:
            return None
        return (str(p.email or ""), bool(getattr(p, "email_verified", False)))

    def job_grant(self, grant_id):
        from origin.models.authority_ledger import AuthorityJobGrant
        row = self.db.get(AuthorityJobGrant, grant_id)
        return None if row is None else job_grant_view(row)

    def claims_of(self, invite_id):
        return (self.db.query(AuthorityGrant)
                .filter(AuthorityGrant.claimed_from == invite_id).count())

    def key(self, grant_id):
        from origin.models.authority_ledger import AuthorityKey
        row = self.db.get(AuthorityKey, grant_id)
        return None if row is None else key_view(row)

    def key_by_hash(self, token_hash):
        from origin.models.authority_ledger import AuthorityKey
        row = self.db.query(AuthorityKey).filter(AuthorityKey.token_hash == token_hash).first()
        return None if row is None else key_view(row)


def _node_view(created_by, member, part_removed_seq=None, confirmed_empty_seq=None) -> dict:
    """A node as both replicas give it. A root is charged once a node under it has gone (review
    29), for good (review 30, F4): the confirmation an older Origin recorded is carried, and
    opens nothing."""
    out = {"created_by": created_by, "member": bool(member)}
    if part_removed_seq is not None:
        out["part_removed_seq"] = int(part_removed_seq)
        out["part_removed"] = True
    if confirmed_empty_seq is not None:
        out["confirmed_empty_seq"] = int(confirmed_empty_seq)
    return out


def reach(db: Session) -> Reach:
    rc = Reach(SqlReplica(db), platform=platform_principals())
    rc.head = head(db)[0]                  # what a memoized answer is keyed by (review 29, L2)
    return rc


# -- what the rules ask of Origin ------------------------------------------------------------------


def _was_creation_edge(db: Session, src: str, dst: str, before_seq: int) -> bool:
    """Was the edge (`src`, `dst`) that entry `before_seq` removed the member's own creation
    edge: the last co-signed `edge.add` for that very pair before it carried `origin`?"""
    row = _before_on_row(db, "\n".join(("edge", src, dst)), ("edge.add", "edge.remove"),
                         before_seq)
    return row is not None and row.kind == "edge.add" and bool(json.loads(row.body).get("origin"))


class History(_RulesHistory):
    """What the rules ask of the ledger's past, answered from Origin's tables."""

    def __init__(self, db) -> None:
        self.db = db

    def derived_owner(self, node_id: str) -> Optional[str]:
        return derived_owner(self.db, node_id)

    def last_link(self, provider: str, subject: str):
        return _last_link(self.db, provider, subject)

    def link_adder(self, src: str, dst: str) -> str:
        return _link_adder(self.db, src, dst)

    def last_creation_parent(self, node: str) -> Optional[str]:
        return _last_creation_parent(self.db, node)

    def non_person_principal(self, principal: str) -> str:
        return non_person_principal(self.db, principal)

    def created_in_batch(self, node: str, batch: str, actor: str) -> Optional[str]:
        if self.db is None:
            return None
        made = self.db.get(AuthorityNode, node)
        if made is None:
            return None
        # The entry that brought the node into being, and nothing that merely restates it.
        row = self.db.get(AuthorityEntry, made.seq)
        if (row is None or row.batch != batch or row.actor != actor or row.bootstrap
                or row.compensates is not None):
            return None
        b = json.loads(row.body)
        if row.kind == "root" and b.get("principal_id") == node:
            return "root"
        if row.kind == "edge.add" and b.get("dst") == node and b.get("origin"):
            return "edge"
        return None


#: Names the authority manifest anchors as the platform's own services, never as a grantee.
_PLATFORM_SERVICES = frozenset({"origin", "mantle", "chorus"})


class Platform(_RulesPlatform):
    """The platform facts the rules read, answered from Origin's config and identity."""

    def known_server(self, name: str) -> bool:
        """A persona or platform server Origin knows: one of its personas, or a name its authority
        manifest anchors (review 14). `agience-server-<anything>` names no one."""
        from origin import config
        if name in getattr(config, "PERSONA_AUDIENCES", ()):
            return True
        try:
            from origin.authority_trust import get_authority_manifest
            anchors = getattr(get_authority_manifest(), "trust_anchors", {}) or {}
        except Exception:  # noqa: BLE001 — no manifest loaded: only the configured personas
            return False
        # The platform's own services are anchored too, and are no one's grantee (review 15).
        return bool(name) and name not in _PLATFORM_SERVICES and name in anchors

    def platform_user_id(self) -> str:
        from origin import config
        return config.AGIENCE_PLATFORM_USER_ID

    def system_principal_id(self) -> Optional[str]:
        from origin import service_identity
        return service_identity.get_system_principal_id()

    def instance_namespace(self):
        from origin import service_identity
        return service_identity.get_instance_namespace()

    def custody_refusal(self) -> Optional[str]:
        from origin.services import custody_plane
        return custody_plane.custody_refusal()


install_platform(Platform())
install_history(History)


def held_artifact_grant(db: Session, parent: str, child: str):
    """The live grant by which `parent` may invoke `child`, or None: active, unexpired, Invoke,
    the child not deleted at Origin, and its maker still reaching Invoke on the child."""
    from origin.models.authority_ledger import AuthorityGrant

    rows = (db.query(AuthorityGrant)
            .filter(AuthorityGrant.grantee_type == ARTIFACT_GRANTEE,
                    AuthorityGrant.grantee_id == str(parent),
                    AuthorityGrant.resource_id == str(child),
                    AuthorityGrant.state == _ACTIVE, AuthorityGrant.effect == "allow")
            .order_by(AuthorityGrant.seq))
    rc = None
    for row in rows:
        if "invoke" not in (row.actions or "").split(",") or not unexpired(row.expires_at):
            continue
        rc = rc or reach(db)
        if rc.gone(str(child)) or not rc.reaches(str(row.created_by), str(child), "invoke"):
            continue
        return row
    return None


def held_reach(db: Session, rc: Reach, person: str, parent: str, child: str) -> dict:
    """What a child's token reaches, as {artifact: sorted actions}: each live grant the child
    holds (`grantee_type` `artifact`), and the child itself with what the parent holds on it, each
    action only while the grant's maker still reaches it and the person reaches it too, never on
    an artifact deleted at Origin."""
    from origin.models.authority_ledger import AuthorityGrant

    rows = (db.query(AuthorityGrant)
            .filter(AuthorityGrant.grantee_type == ARTIFACT_GRANTEE,
                    AuthorityGrant.state == _ACTIVE, AuthorityGrant.effect == "allow")
            .filter(((AuthorityGrant.grantee_id == str(child))
                     | ((AuthorityGrant.grantee_id == str(parent))
                        & (AuthorityGrant.resource_id == str(child)))))
            .order_by(AuthorityGrant.seq))
    out: dict = {}
    for row in rows:
        rid = str(row.resource_id)
        if rid == str(parent) or not unexpired(row.expires_at) or rc.gone(rid):
            continue
        for action in (row.actions or "").split(","):
            action = action.strip()
            if (action in ARTIFACT_ACTIONS and rc.reaches(str(row.created_by), rid, action)
                    and rc.reaches(str(person), rid, action)):
                out.setdefault(rid, set()).add(action)
    return {rid: sorted(acts) for rid, acts in sorted(out.items())}


#: The ids Mantle derives from a person's id for what first sign-in makes (`user_provisioning`,
#: `events.observation`): their card, their own card beside an old one, their Inbox, and their
#: observations container. Registered, or created by an edge, only by that person.
#: Every id Mantle derives from a person, in one place (cross-checked against Mantle's own
#: functions by `test_f11_origin_s_forms_are_mantle_s`):
#:   * URL forms (`uuid5(NAMESPACE_URL, …)`): the person card, their own card beside an old one,
#:     their Inbox, their observations container;
#:   * their local collection (`shard.local_collection`), by person id or by email;
#:   * identity-member ids (`services.artifact_identity`, `uuid5(NS, principal\nkey)`) for the
#:     natural keys the platform itself uses: a caller-chosen key cannot be enumerated, so only
#:     these well-known ones are protected (an id squatted on a private key is cleared with the
#:     operator's `retire-root`);
#:   * seeded slugs templated per person (`{{user.id}}`, `{{user.email}}`), under the instance
#:     namespace, for the seed namespaces below.
DERIVED_URL_FORMS = ("agience://person/{p}", "agience://person/{p}/own",
                     "agience://workspace/inbox/{p}", "agience://observations/{p}")
_EMBER_NS = uuid.uuid5(uuid.NAMESPACE_DNS, "ember.agience.ai")
WELL_KNOWN_IDENTITY_KEYS = ("ember:memory",)
SEED_NAMESPACES = ("user", "agience", "platform")
_derived_cache: Dict[str, str] = {}
_derived_people: set = set()


def derived_ids(person: str, *, email: Optional[str] = None) -> List[str]:
    """Every id Mantle derives from `person` (and their address, where Mantle uses it)."""
    out = [str(uuid.uuid5(uuid.NAMESPACE_URL, f.format(p=person))) for f in DERIVED_URL_FORMS]
    names = [person] + ([email] if email else [])
    out += [str(uuid.uuid5(_EMBER_NS, f"local-collection:{n}")) for n in names]
    out += [str(uuid.uuid5(_IDENTITY_NS, f"{person}\n{k}")) for k in WELL_KNOWN_IDENTITY_KEYS]
    try:
        from origin import service_identity
        ns = service_identity.get_instance_namespace()
    except Exception:  # noqa: BLE001 — no instance namespace: those forms cannot exist here
        ns = None
    if ns is not None:
        out += [str(uuid.uuid5(ns, f"{sn}/{n}")) for sn in SEED_NAMESPACES for n in names]
    return out


def derived_owner(db: Optional[Session], node_id: str) -> Optional[str]:
    """The person `node_id` is derived from, or None. Computed over Origin's own person rows, so
    whoever submits an id cannot say whose it is."""
    if db is None:
        return None
    from origin.models.person import Person

    rows = {str(i): (e or "").lower() for (i, e) in db.query(Person.id, Person.email)}
    # Keyed by (person, address): a changed address derives its own ids, and the old ones stay the
    # person's (they may hold rows Mantle made under them).
    fresh = {(p, e) for p, e in rows.items()} - _derived_people
    for person, email in fresh:
        for node in derived_ids(person, email=email or None):
            _derived_cache[node] = person
            _squat_alert(db, node, person)
    _derived_people.update(fresh)
    owner = _derived_cache.get(str(node_id))
    return owner if owner in rows else None


def _squat_alert(db: Session, node: str, person: str) -> None:
    """An id derived from `person` that someone else already registered (before the person
    signed up, or under an address they took later) raises an operator alert; the operator
    clears it with `retire_root`."""
    try:
        root = db.get(AuthorityRoot, node)
    except Exception:  # noqa: BLE001 — no replica tables: nothing to compare
        return
    if root is None or not root.registered_by or root.registered_by == person:
        return
    from origin.models.authority_ledger import OperatorAlert
    if db.query(OperatorAlert).filter(OperatorAlert.kind == "derived_id_squatted",
                                      OperatorAlert.resource_id == node).first():
        return
    db.add(OperatorAlert(kind="derived_id_squatted", seq=int(root.seq or 0), resource_id=node,
                         subject=person, actor=root.registered_by,
                         detail=f"{node} is derived from {person} and was registered by "
                                f"{root.registered_by}; retire it with retire-root"))
    db.commit()


def _last_link(db: Session, provider: str, subject: str) -> Optional[AuthorityEntry]:
    rows = (db.query(AuthorityEntry).filter(AuthorityEntry.kind == "link")
            .order_by(AuthorityEntry.seq.desc()).all())
    for row in rows:
        b = json.loads(row.body)
        if b.get("provider") == provider and b.get("subject") == subject:
            return row
    return None


def _decide_compensation(db: Session, ctx: Context, b: dict) -> str:
    """A compensating entry withdraws entry `ctx.compensates`, made by the same actor, while it is
    still the latest change to that row."""
    row = db.get(AuthorityEntry, int(ctx.compensates))
    # A withdrawal retried later (Mantle's outstanding one) comes as the system principal's
    # narrowing: any actor's entry, past the window, and still only while it is the latest change.
    retried = ctx.kind in ("background", "operator")
    if row is not None and row.resolved_by:
        raise EntryRefused(f"the operator resolved entry {row.seq}; nothing is left to withdraw",
                           410)
    if row is not None and row.confirmed:
        raise EntryRefused("Mantle confirmed the write this entry was made for; it is not "
                           "withdrawn by compensation")
    if row is None or (row.actor != ctx.actor and not retried):
        raise EntryRefused("a compensating entry withdraws an entry the same actor made")
    if row.credential_ref != ctx.ref and not retried:
        raise EntryRefused("a compensating entry comes on the credential the entry was made on")
    made = row.created_time if row.created_time.tzinfo else row.created_time.replace(
        tzinfo=timezone.utc)
    if not retried and datetime.now(timezone.utc) - made > timedelta(
            seconds=COMPENSATION_WINDOW_SECONDS):
        raise EntryRefused(f"a compensating entry comes within {COMPENSATION_WINDOW_SECONDS}s "
                           f"of the entry it withdraws")
    orig = json.loads(row.body)
    # A deny whose write did not commit was never in force in Mantle's store: its own actor
    # withdraws it, within the window. Nobody else does, the system principal's retry included;
    # an unconfirmed deny past that is settled only by the operator's resolve.
    if row.kind == "grant" and orig.get("effect") == "deny" and ctx.kind == "background":
        raise EntryRefused("a retried withdrawal never lifts a deny; the operator resolves it")
    if row.kind == "edge.add" and b["kind"] == "edge.remove" and (
            orig["src"], orig["dst"]) == (b["src"], b["dst"]):
        cur = db.get(AuthorityEdge, (b["src"], b["dst"]))
    elif row.kind == "grant" and b["kind"] == "grant" and orig["grant_id"] == b["grant_id"] \
            and b["state"] == "retired":
        cur = db.get(AuthorityGrant, b["grant_id"])
    else:
        raise EntryRefused("a compensating entry is the narrowing inverse of the entry it "
                           "withdraws", 400)
    if cur is None or cur.seq != row.seq:
        latest = db.get(AuthorityEntry, cur.seq) if cur is not None else None
        raise EntryRefused(
            "the row has changed since; it is not withdrawn (latest entry "
            f"{cur.seq if cur is not None else 'none'}"
            f"{', a withdrawal' if latest is not None and latest.compensates is not None else ''}"
            ")", 409)
    ctx.restored = prior_state(db, row)
    # The entry's own actor, on its own credential, within its window, undoes its own failed
    # write whatever that restores. Anyone else's withdrawal (the system principal's retry, the
    # operator's) only narrows: it never makes a grant more live, or an edge conduct more, than it
    # does now. The operator lifts an unconfirmed deny by settling it (`resolve_unconfirmed`).
    if retried and not getattr(ctx, "settle", False) and _restores_wider(db, row, ctx.restored):
        raise EntryRefused("a withdrawal on a background or operator credential only narrows; "
                           "this one would widen reach, so it is the entry's own actor's, or the "
                           "operator's to settle")
    if not retried and _restores_wider(db, row, ctx.restored):
        # The entry's own actor undoes their write only while they still hold what it was made
        # under: a widening restoration is decided as that change, now.
        rc = reach(db)
        restored = ctx.restored
        orig = json.loads(row.body)
        if restored["kind"] == "grant" and orig.get("state") == "deleted":
            # A grant retired with its resource deleted (the one grant change a token Mantle holds
            # makes, review 12): undone only while the actor still holds the Delete it was made
            # under, on the collection the resource was removed from.
            parents = [json.loads(e.body).get("src") for e in db.query(AuthorityEntry).filter(
                AuthorityEntry.batch == row.batch, AuthorityEntry.kind == "edge.remove",
                AuthorityEntry.actor == row.actor) if json.loads(e.body).get("dst")
                == restored["resource_id"] and _was_creation_edge(
                    db, json.loads(e.body).get("src") or "", restored["resource_id"], e.seq)]
            if not any(p and rc.reaches(ctx.actor, p, "delete") for p in parents):
                raise EntryRefused("the actor no longer holds the Delete this deletion was made "
                                   "under; it is not undone")
        elif restored["kind"] == "grant":
            again = Context(actor=ctx.actor, kind=ctx.kind, ref=ctx.ref, batch=None,
                            compensates=ctx.compensates)
            again.db = db
            _decide_grant(rc, again, restored)
        elif not rc.has_any_action(ctx.actor, restored["src"], "admin"):
            raise EntryRefused("the actor no longer holds Admin on the collection; the "
                               "withdrawal would widen what its edge conducts")
    return f"withdraws entry {row.seq}"


def _restores_wider(db: Session, row: AuthorityEntry, restored: dict) -> bool:
    if restored["kind"] == "grant":
        cur = db.get(AuthorityGrant, restored["grant_id"])
        return _widens(_grant_of(cur) if cur is not None else None, _grant_from_body(restored))
    if restored["kind"] == "edge.add":
        cur = db.get(AuthorityEdge, (restored["src"], restored["dst"]))
        if cur is None:
            return True
        return (bool(restored["origin"]) and not bool(cur.origin)) or _wider_mask(
            _prop_load(cur.propagate), restored["propagate"])
    return False


def _row_key(kind: str, b: dict) -> tuple:
    if kind == "grant":
        return ("grant", b["grant_id"])
    if kind == "key":
        return ("key", b["grant_id"])
    return ("edge", b["src"], b["dst"])


#: The kinds of entry that write a replica row, and what names the row.
_ROW_KINDS = ("grant", "key", "edge.add", "edge.remove")


def row_key_of(kind: str, b: dict) -> Optional[str]:
    """The replica row entry body `b` of `kind` writes, as `authority_ledger.row_key` holds it, or
    None for a kind that writes no grant, key or edge row."""
    if kind not in _ROW_KINDS:
        return None
    try:
        return "\n".join(_row_key(kind, b))
    except (KeyError, TypeError):
        return None


def edge_dst_of(kind: str, b: dict) -> Optional[str]:
    """An edge entry's `dst`, as `authority_ledger.edge_dst` holds it; None for any other entry."""
    if kind in ("edge.add", "edge.remove") and isinstance(b.get("dst"), str):
        return b["dst"]
    return None


def _before_on_row(db: Session, key: str, kinds: tuple, before_seq: int):
    """The newest entry of `kinds` before `before_seq` that wrote row `key`: one indexed read."""
    return (db.query(AuthorityEntry)
            .filter(AuthorityEntry.row_key == key, AuthorityEntry.seq < before_seq,
                    AuthorityEntry.kind.in_(kinds))
            .order_by(AuthorityEntry.seq.desc()).first())


def prior_state(db: Session, row: AuthorityEntry) -> dict:
    """What withdrawing entry `row` restores: its row as the entry before it on that row left it
    (every entry's body is the row's whole state, a withdrawal's included), or, when `row` brought
    the row into being, its absence: a grant retired, an edge removed. One indexed read, however
    long the ledger is."""
    b = json.loads(row.body)
    key = _row_key(row.kind, b)
    kinds = ("grant",) if key[0] == "grant" else ("edge.add", "edge.remove")
    prev = _before_on_row(db, "\n".join(key), kinds, row.seq)
    if prev is not None:
        return normalise(json.loads(prev.body))
    if key[0] == "grant":
        return normalise({**b, "state": "retired"})
    return {"kind": "edge.remove", "src": b["src"], "dst": b["dst"]}


#: How long a batch Origin issued stays open: one operation's submissions, seconds apart.
BATCH_WINDOW_SECONDS = 60


def open_batch(db: Session, batch: Optional[str], credential_ref: str) -> str:
    """The batch this submission belongs to. Without one, Origin issues a new batch; with one,
    it must be a batch Origin issued, to this same credential, within its window. One
    operation, one credential, one batch: a batch name chosen by the caller means nothing."""
    import secrets

    now = datetime.now(timezone.utc)
    if batch is None:
        bid = secrets.token_hex(16)
        db.add(AuthorityBatch(batch_id=bid, credential_ref=credential_ref, created_time=now))
        db.commit()
        return bid
    row = db.get(AuthorityBatch, batch)
    if (row is None or row.credential_ref != credential_ref
            or now - _aware(row.created_time) > timedelta(seconds=BATCH_WINDOW_SECONDS)):
        raise EntryRefused("not a batch Origin issued to this credential, or it has closed", 403)
    return batch


def confirm_digest(seqs: list) -> str:
    return hashlib.sha256(canonical({"seqs": [int(s) for s in seqs]}).encode("utf-8")).hexdigest()


def confirm(db: Session, seqs: list, submitted_by: str) -> int:
    """`submitted_by` committed the writes these entries were made for. Only entries it submitted
    and that are still pending are confirmed; any other seq refuses the whole call."""
    rows = [db.get(AuthorityEntry, int(s)) for s in seqs]
    for s, row in zip(seqs, rows):
        if row is None or row.submitted_by != submitted_by or row.confirmed or row.resolved_by:
            raise EntryRefused(f"entry {s} is not one this service submitted and holds pending",
                               403)
    for row in rows:
        row.confirmed = True
    db.commit()
    return len(rows)


def unconfirmed(db: Session) -> list:
    """Entries submitted and neither confirmed nor resolved: a write that may not have committed,
    or a withdrawal still due at Mantle."""
    q = (db.query(AuthorityEntry).filter(AuthorityEntry.confirmed.is_(False),
                                          AuthorityEntry.resolved_by.is_(None))
         .order_by(AuthorityEntry.seq))
    return [_entry_view(r) for r in q]


def _entry_view(r) -> dict:
    return {"seq": r.seq, "kind": r.kind, "body": json.loads(r.body), "actor": r.actor,
            "credential_kind": r.credential_kind, "credential_ref": r.credential_ref,
            "batch": r.batch, "confirmed": bool(r.confirmed), "resolved_by": r.resolved_by,
            "created_time": _aware(r.created_time).isoformat()}


def entries_by_credential(db: Session, credential_ref: Optional[str], since, until) -> list:
    q = db.query(AuthorityEntry)
    if credential_ref:
        q = q.filter(AuthorityEntry.credential_ref == credential_ref)
    if since is not None:
        q = q.filter(AuthorityEntry.created_time >= since)
    if until is not None:
        q = q.filter(AuthorityEntry.created_time <= until)
    return [_entry_view(r) for r in q.order_by(AuthorityEntry.seq)]


def _last_creation_parent(db: Session, node: str) -> Optional[str]:
    """The `src` of the last creation edge (`edge.add`, origin) the ledger added into `node`."""
    for row in (db.query(AuthorityEntry).filter(AuthorityEntry.edge_dst == node,
                                                AuthorityEntry.kind == "edge.add")
                .order_by(AuthorityEntry.seq.desc())):
        b = json.loads(row.body)
        if b.get("dst") == node and b.get("origin"):
            return b.get("src")
    return None


def restore_creation_edge(db: Session, seq: int, operator_id: str, ref: str) -> dict:
    """The operator undoes entry `seq`, an `edge.remove` that took a member's creation edge while
    another container still held it (2026-11-14: a drag-move did, and Origin read the member as
    deleted). The creation edge comes back as it was, mask included; nothing else changes.
    Refused unless the member is still held elsewhere and has no creation edge now."""
    row = db.get(AuthorityEntry, int(seq))
    if row is None or row.kind != "edge.remove":
        raise EntryRefused(f"entry {seq} is not an edge removal", 400)
    b = json.loads(row.body)
    prev = _before_on_row(db, "\n".join(("edge", b["src"], b["dst"])), ("edge.add",), row.seq)
    prior = json.loads(prev.body) if prev is not None else None
    if prior is None or not prior.get("origin"):
        raise EntryRefused(f"entry {seq} did not remove a creation edge", 400)
    holders = db.query(AuthorityEdge).filter(AuthorityEdge.dst == b["dst"])
    if holders.filter(AuthorityEdge.origin.is_(True)).count():
        raise EntryRefused(f"{b['dst']} has a creation edge now", 409)
    if not holders.count():
        raise EntryRefused(f"no container holds {b['dst']}: it was deleted, not orphaned", 409)
    body = {"kind": "edge.add", "src": b["src"], "dst": b["dst"], "origin": True,
            "propagate": prior.get("propagate")}
    return append(db, body, actor=Actor(operator_id, "operator", ref),
                  submitted_jti=f"console:{ref}")


def _link_adder(db: Session, src: str, dst: str) -> str:
    """Whoever added the edge src -> dst, or "" (no such edge, or no adder recorded)."""
    row = db.get(AuthorityEdge, (src, dst))
    return (row.added_by or "") if row is not None else ""


def _link_adder_mask(rc: Reach, db: Session, src: str, dst: str) -> list:
    """What the link src -> dst conducts once restated: `link_mask` over its adder's actions on
    what it links, the mask a link that adder wrote now would carry."""
    adder = _link_adder(db, src, dst)
    return link_mask(a for a in ACTIONS if adder and rc.reaches(adder, dst, a))


def links_to_conduct(db: Session) -> tuple:
    """The links the rewrite conducts, and the ones it leaves blocked: `(conduct, kept)`, each a
    sorted list; `conduct` holds `(src, dst, mask)` with the mask each is restated to, and `kept`
    holds `(src, dst, added_by)` for those whose adder's link would conduct nothing. Decided on the
    store as it stands, before any of them changes."""
    rc = reach(db)
    conduct, kept = [], []
    for row in (db.query(AuthorityEdge).filter(AuthorityEdge.origin.is_(False))
                .order_by(AuthorityEdge.src, AuthorityEdge.dst)):
        if not _same_mask(_prop_load(row.propagate), []):
            continue
        mask = _link_adder_mask(rc, db, row.src, row.dst)
        if mask:
            conduct.append((row.src, row.dst, mask))
        else:
            kept.append((row.src, row.dst, row.added_by or ""))
    return conduct, kept


def conduct_existing_links(db: Session, operator_id: str, ref: str) -> list:
    """The operator's rewrite of existing links (John, 2026-11-15): each link stored with the empty
    mask is restated to conduct what a link its adder wrote now would (`link_mask`: the adder's
    actions less Share and Admin, and nothing without Share), one `edge.add` entry each, in
    `links_to_conduct` order. Returns the receipts."""
    conduct, _kept = links_to_conduct(db)
    actor = Actor(operator_id, "operator", ref)
    return [append(db, {"kind": "edge.add", "src": src, "dst": dst, "origin": False,
                        "propagate": mask}, actor=actor, submitted_jti=f"console:{ref}")
            for src, dst, mask in conduct]


def revoke_entry(db: Session, seq: int, operator_id: str, ref: str) -> Optional[dict]:
    """The operator's narrowing undoing entry `seq`: a grant it made is revoked, an edge it
    added is removed. Appended to the ledger as the operator's entry. None if nothing is left
    to undo."""
    row = db.get(AuthorityEntry, int(seq))
    if row is None:
        raise EntryRefused(f"no entry {seq}", 404)
    b = json.loads(row.body)
    if row.kind == "grant" and b.get("effect") == "allow" and b.get("state") == "active":
        cur = db.get(AuthorityGrant, b["grant_id"])
        if cur is None or cur.state != "active":
            return None
        inverse = {**b, "state": "revoked"}
        current = _grant_of(cur)
        inverse = {**inverse, "actions": sorted(current.actions), "effect": current.effect,
                   "expires_at": current.expires_at}
    elif row.kind == "edge.add":
        if db.get(AuthorityEdge, (b["src"], b["dst"])) is None:
            return None
        inverse = {"kind": "edge.remove", "src": b["src"], "dst": b["dst"]}
    else:
        raise EntryRefused("only a grant or an added edge is revoked here", 400)
    return append(db, inverse, actor=Actor(operator_id, "operator", ref),
                  submitted_jti=f"console:{ref}")


def key_view(row) -> dict:
    """A key as Origin holds it: never its token, which Origin never stored."""
    return {"grant_id": row.grant_id, "hint": row.hint, "name": row.name, "agent": row.agent,
            "expires_at": row.expires_at, "state": row.state, "created_by": row.created_by,
            "token_hash": row.token_hash}


def job_grant_view(row) -> dict:
    return {"grant_id": row.grant_id, "job": row.job, "principal": row.principal,
            "collections": json.loads(row.collections or "[]"), "expires_at": row.expires_at,
            "reach": json.loads(getattr(row, "reach", None) or "[]"),
            "actions": json.loads(getattr(row, "actions", None) or "[]"),
            "state": row.state, "created_by": row.created_by, "seq": row.seq}


def _job_grant_body(v: dict, state: str) -> dict:
    """A job grant's entry body from its view, in `state`: its reach kept when it has one."""
    return {"kind": "job_grant", "grant_id": v["grant_id"], "job": v["job"],
            "principal": v["principal"], "collections": v["collections"],
            "expires_at": v["expires_at"], "state": state,
            **({"reach": v["reach"]} if v.get("reach") else {}),
            **({"actions": v["actions"]} if v.get("actions") else {})}


def _held_for_tests(grant_id: str) -> bool:
    """A test-only seam (review 18): the job grants a test states as held without a grantor
    (`origin.tests.authority_fixtures.HELD_FOR_TESTS`). Honoured only while pytest is loaded and
    that test module is imported; production holds no such list."""
    import sys
    from pathlib import Path
    if "pytest" not in sys.modules:
        return False
    fixtures = sys.modules.get("origin.tests.authority_fixtures")
    # This source tree's own `tests` folder, beside this package, and no other: a wheel carries
    # no tests (`exclude = ["origin.tests*"]`), so a module planted under that name elsewhere is
    # not this seam (review 19).
    here = Path(__file__).resolve().parents[1] / "tests" / "authority_fixtures.py"
    try:
        theirs = Path(getattr(fixtures, "__file__", "") or "").resolve()
    except (OSError, ValueError):
        return False
    if fixtures is None or theirs != here:
        return False
    return grant_id in (getattr(fixtures, "HELD_FOR_TESTS", None) or ())


def grant_still_held(db: Session, row, *, rc: Optional[Reach] = None) -> bool:
    """Does the job grant's grantor still hold what it was granted under? The platform's own
    grant: the platform principal holds Admin on every collection it names. A person's: the grantor
    is an active person and still the key's own person, or Admin on each collection (review 9,
    M5). Checked when a delegation is minted and when one is used. `rc`: a reach the caller
    already built for this request; None builds one."""
    from origin import service_identity
    from origin.models.person import Person

    if _held_for_tests(row.grant_id):
        return True
    rc = rc or reach(db)
    cols = json.loads(row.collections or "[]")
    system = service_identity.get_system_principal_id()
    if system and row.principal == system:
        return all(_admin_and_read(rc, system, c) for c in cols)
    if row.job == NON_PERSON_CUSTODY_JOB and not cols and not rc.r.is_person(row.principal):
        # The operator's split of a non-person principal's key (review 26, H1): held while its
        # grantor is still the operator and the principal is still no person's.
        from origin.services.platform_settings_service import settings as _ps
        try:
            operator = str(_ps.get("platform.operator_id") or "")
        except Exception:  # noqa: BLE001 — no settings: no operator
            operator = ""
        if operator and str(row.created_by) == operator:
            try:
                non_person_principal(db, str(row.principal))
            except EntryRefused:
                return False
            # Over a charged root (review 31): held only for its recorded rotated key, and only
            # while that key's split is reading back. Once the share is activated, it has ended.
            if charged_root(rc, str(row.principal)):
                rot = _rotation(db, str(row.principal))
                return (rot is not None and rot.grant_id == row.grant_id
                        and charged_split_open(db, str(row.principal)))
            return True
    try:
        person = db.get(Person, uuid.UUID(str(row.created_by)))
    except (ValueError, TypeError):
        person = None
    if person is None or person.deactivated_at is not None:
        return False
    return _job_scope(rc, str(row.created_by), row.principal, cols)


def live_job_grant(db: Session, *, job: str, principal: str):
    """The live job grant naming `job` that covers `principal` (its own key, or a listed
    collection's key), or None."""
    from origin.models.authority_ledger import AuthorityJobGrant
    from origin.services.authority_reach import collection_key_collection

    coll = collection_key_collection(principal)
    now = datetime.now(timezone.utc)
    for row in db.query(AuthorityJobGrant).filter(AuthorityJobGrant.job == job,
                                                  AuthorityJobGrant.state == _ACTIVE):
        try:
            if parse_time(row.expires_at) <= now:
                continue
        except ValueError:
            continue
        cols = set(json.loads(row.collections or "[]"))
        if (row.principal == principal or (coll is not None and coll in cols)) and \
                grant_still_held(db, row):
            return row
    return None


def job_grants(db: Session) -> list:
    from origin.models.authority_ledger import AuthorityJobGrant
    return [job_grant_view(r) for r in
            db.query(AuthorityJobGrant).order_by(AuthorityJobGrant.seq)]


def person_job_grants(db: Session, person_id: str) -> list:
    """The job grants a person made, or that name their own key."""
    from origin.models.authority_ledger import AuthorityJobGrant
    return [job_grant_view(r) for r in db.query(AuthorityJobGrant).filter(
        (AuthorityJobGrant.created_by == person_id) | (AuthorityJobGrant.principal == person_id))
        .order_by(AuthorityJobGrant.seq)]


def page_job_grant(db: Session, person_id: str, *, job: str, expires_at: str,
                   principal: Optional[str] = None, collections: Optional[list] = None,
                   reach: Optional[list] = None, actions: Optional[list] = None) -> dict:
    """A job grant the person makes at Origin's own page (their session and a step-up, checked by
    the route), appended as theirs."""
    entry = {"kind": "job_grant", "grant_id": "jg-" + secrets.token_hex(8), "job": job,
             "principal": principal or person_id, "collections": list(collections or []),
             "expires_at": expires_at, "state": _ACTIVE,
             **({"reach": list(reach)} if reach else {}),
             **({"actions": list(actions)} if actions else {})}
    return append(db, entry, actor=Actor(person_id, ORIGIN_PAGE, f"page:{person_id}"))


def session_entry(db: Session, person_id: str, entry: dict,
                  proof: Optional[dict] = None) -> dict:
    """An authority change the person makes in their own Origin session (review 12), decided by
    the same rules as any of theirs, appended as theirs. A job grant is not made here. `proof`
    carries an invite claim's token (`{"invite_id", "token"}`)."""
    b = normalise(entry)
    if b["kind"] == "job_grant":
        raise EntryRefused("a job grant is made on Origin's own page at POST /auth/me/job-grants")
    if b["kind"] not in ("grant", "edge.add", "edge.remove"):
        raise EntryRefused("the session makes grants, invites, denies and edge changes", 400)
    return append(db, b, actor=Actor(person_id, ORIGIN_SESSION, f"session:{person_id}"),
                  submitted_jti=f"session:{secrets.token_hex(8)}", proof=proof)


def page_revoke_job_grant(db: Session, person_id: str, grant_id: str) -> Optional[dict]:
    """The person revokes a job grant they made or that names their key: None if it is not one
    of theirs."""
    from origin.models.authority_ledger import AuthorityJobGrant
    row = db.get(AuthorityJobGrant, grant_id)
    if row is None or person_id not in (row.created_by, row.principal):
        return None
    v = job_grant_view(row)
    if v["state"] != _ACTIVE:
        return {"grant_id": grant_id, "state": v["state"]}
    return append(db, _job_grant_body(v, "revoked"),
                  actor=Actor(person_id, ORIGIN_PAGE, f"page:{person_id}"))


KEY_PREFIX = "agk_"          # Mantle's `grant_key_service.KEY_PREFIX`: the form it authenticates


def _key_body(v: dict, state: str) -> dict:
    return {"kind": "key", "grant_id": v["grant_id"], "token_hash": v["token_hash"],
            "hint": v["hint"], "name": v["name"], "expires_at": v["expires_at"], "state": state,
            **({"agent": v["agent"]} if v.get("agent") else {})}


def page_mint_key(db: Session, person_id: str, *, name: str, expires_at: str, members: list,
                  agent: Optional[str] = None) -> dict:
    """A grant key the person mints at Origin's own page (their session and a step-up, checked by
    the route): the key, then one grant per member (`{resource_id, actions, name?}`), each decided
    as any grant of theirs (Admin on the resource, nothing they do not hold). A member's name is
    the role it gives the key there (a queue's role, say). A member refused revokes
    the key before the refusal is raised, so no half-made key is left live. Returns the receipt
    and the raw token, which is shown once and stored nowhere."""
    if not isinstance(members, list) or not members or len(members) > 64:
        raise EntryRefused("a key carries 1 to 64 members", 400)
    for m in members:
        if not isinstance(m, dict) or set(m) - {"resource_id", "actions", "name"}:
            raise EntryRefused("a member is {resource_id, actions, name?}", 400)
    # What would refuse a member for what it names is refused before the key is written, so a
    # refused mint leaves nothing behind (2026-11-14, 71/test: one left a live key with no member).
    rc = reach(db)
    for m in members:
        res = m.get("resource_id")
        if not isinstance(res, str) or not res or not _seen(rc, res):
            raise EntryRefused(f"{res!r} is unknown to Origin; a key carries only what exists", 400)
        if rc.gone(res):
            raise EntryRefused(f"{res} was deleted at Origin; nothing is granted on it", 409)
    token = f"{KEY_PREFIX}{secrets.token_urlsafe(32)}"
    key_id = str(uuid.uuid4())
    actor = Actor(person_id, ORIGIN_PAGE, f"page:{person_id}")
    body = {"kind": "key", "grant_id": key_id,
            "token_hash": hashlib.sha256(token.encode()).hexdigest(), "hint": token[-4:],
            "name": name, "expires_at": expires_at, "state": _ACTIVE,
            **({"agent": agent} if agent else {})}
    receipt = append(db, body, actor=actor)
    batch = receipt.get("batch")
    try:
        for m in members:
            r = append(db, {"kind": "grant", "grant_id": str(uuid.uuid4()), "grantee_id": key_id,
                            "grantee_type": "grant", "resource_id": m.get("resource_id"),
                            "actions": m.get("actions"), "effect": "allow", "state": _ACTIVE,
                            "expires_at": normalise(body)["expires_at"], "target": None,
                            "max_claims": None,
                            **({"name": m["name"]} if m.get("name") is not None else {})},
                       actor=actor, batch=batch)
            batch = r.get("batch", batch)
    except Exception:
        # Any member refused, for any reason: the key goes with it, so none is left live.
        row = _key_row(db, key_id)
        if row is not None and row.state == _ACTIVE:
            append(db, _key_body(key_view(row), "revoked"), actor=actor)
        raise
    return {"grant_id": key_id, "token": token, "receipt": receipt}


def _key_row(db: Session, key_id: str):
    from origin.models.authority_ledger import AuthorityKey
    return db.get(AuthorityKey, key_id)


def person_keys(db: Session, person_id: str) -> list:
    """The keys the person minted, with what each carries; no token, no hash."""
    from origin.models.authority_ledger import AuthorityKey
    out = []
    for row in (db.query(AuthorityKey).filter(AuthorityKey.created_by == person_id)
                .order_by(AuthorityKey.seq)):
        v = key_view(row)
        v.pop("token_hash")
        v["members"] = [{"resource_id": g.resource_id, "actions": g.actions.split(",")
                         if g.actions else [], "state": g.state,
                         **({"name": g.name} if g.name else {})}
                        for g in db.query(AuthorityGrant).filter(
                            AuthorityGrant.grantee_id == row.grant_id,
                            AuthorityGrant.grantee_type == "grant")]
        out.append(v)
    return out


def page_revoke_key(db: Session, person_id: str, key_id: str) -> Optional[dict]:
    """The person revokes a key they minted: None if it is not one of theirs."""
    row = _key_row(db, key_id)
    if row is None or row.created_by != person_id:
        return None
    if row.state != _ACTIVE:
        return {"grant_id": key_id, "state": row.state}
    return append(db, _key_body(key_view(row), "revoked"),
                  actor=Actor(person_id, ORIGIN_PAGE, f"page:{person_id}"))


def revoke_person_job_grants(db: Session, person_id: str) -> int:
    """Every live job grant the person made, revoked as the operator's narrowing (sign-out
    everywhere): their own right to revoke may already be gone with their Admin."""
    from origin.models.authority_ledger import AuthorityJobGrant
    n = 0
    for row in db.query(AuthorityJobGrant).filter(AuthorityJobGrant.created_by == person_id,
                                                  AuthorityJobGrant.state == _ACTIVE).all():
        v = job_grant_view(row)
        append(db, _job_grant_body(v, "revoked"),
               actor=Actor(person_id, "operator", f"sign-out:{person_id}"),
               submitted_jti=f"sign-out:{person_id}")
        n += 1
    return n


def non_person_principal(db: Session, principal: str) -> str:
    """`principal`, when it is a key principal the operator may grant `platform.custody` over:
    one of the platform's own (`platform_principals`, review 27) that Origin's replica knows a
    root for. A person's key is theirs to grant, a collection's or a root's its Admins'.
    Otherwise `EntryRefused`."""
    if not isinstance(principal, str) or not principal or len(principal) > 128:
        raise EntryRefused("principal is a key principal's id", 400)
    rc = reach(db)
    if principal not in platform_principals() and not (_a_root(rc, principal)
                                                       and rc.part_removed(principal)):
        raise EntryRefused("the operator grants this over the platform user, the system "
                           "principal, a persona's server principal or a charged root only; a "
                           "person's key is theirs to grant, a collection's or a root's its "
                           "Admins'", 403)
    if rc.r.is_person(principal):
        raise EntryRefused("a person's key is theirs to grant, never the operator's", 403)
    if rc.r.root_entry(principal) is None:
        raise EntryRefused("Origin's replica knows no root for this principal", 404)
    return principal


#: The longest the operator's `platform.custody` grant over a charged root lives (review 31): the
#: split and its read-back, no more.
CHARGED_CUSTODY_MAX_HOURS = 2

_KCV_RE = re.compile(r"^[0-9a-f]{32}$")


def charged_root(rc: "Reach", principal: str) -> bool:
    """Is `principal` a charged root: a root (`_a_root`) a part of which was removed?"""
    return _a_root(rc, principal) and rc.part_removed(principal)


def rotation_kcv(db: Session, principal: str) -> Optional[str]:
    """The key-check value of the key step 21 rotated this charged root onto, as the operator
    recorded it, or None."""
    from origin.models.key_custody import ChargedRootRotation
    row = db.get(ChargedRootRotation, str(principal))
    return row.kcv if row is not None else None


def record_rotation(db: Session, principal: str, kcv: str, operator_id: str) -> dict:
    """The operator records step 21's rotation of a charged root's key (review 31): the rotated
    key's key-check value, read from the rotation's own report (`charged_roots`). A later
    rotation of the same root replaces it, and opens a split of its own: no grant is bound to it
    yet, and no share written under it (review 32). Refused for anything but a charged root, once
    Origin holds an activated share for it (a split key is not rotated; a seed's re-mark makes it
    pending again), and for a kcv Origin already holds or held a share of (the current share's,
    or any in its share history): such a kcv is no freshly rotated key's."""
    from origin.models.key_custody import (
        ChargedRootRotation, KeyCustodyShare, KeyCustodyShareHistory)

    if not isinstance(kcv, str) or not _KCV_RE.match(kcv):
        raise EntryRefused("kcv is 32 lowercase hex characters", 400)
    if not isinstance(principal, str) or not principal or len(principal) > 128:
        raise EntryRefused("principal is a key principal's id", 400)
    if not charged_root(reach(db), principal):
        raise EntryRefused("a rotation is recorded only for a charged root", 409)
    share = db.get(KeyCustodyShare, principal)
    if share is not None and not share.rekey_pending:
        raise EntryRefused("Origin holds an activated share for this root: its key is split, "
                           "and a split key is not rotated", 409)
    held = {share.kcv} if share is not None else set()
    held |= {h.kcv for h in db.query(KeyCustodyShareHistory).filter(
        KeyCustodyShareHistory.principal_id == principal)}
    prior = db.get(ChargedRootRotation, principal)
    # The one kcv that may be recorded again (review 33, F2): this root's own pending share,
    # written under an earlier record of this very kcv, whose read-back at Mantle failed. The new
    # record still needs a fresh write before anything is released.
    resplit = (share is not None and share.rekey_pending and share.kcv == kcv
               and prior is not None and prior.kcv == kcv and bool(prior.share_written))
    if kcv in held and not resplit:
        raise EntryRefused("Origin holds or held a share of the key with this kcv: it is no "
                           "freshly rotated key's; run step 21 again and record the new kcv", 409)
    row = prior
    if row is None:
        row = ChargedRootRotation(principal_id=principal, kcv=kcv, recorded_by=str(operator_id))
        db.add(row)
    else:
        row.kcv, row.recorded_by = kcv, str(operator_id)
        row.recorded_time = datetime.now(timezone.utc)
    row.grant_id, row.share_written = None, False
    # The custody grant bound to the record before this one ends with it (review 34), revoked
    # before the new record is committed, in the same transaction (review 35): a grant that lands
    # after the record is bound to it and stays live, and none is bound to it and then revoked.
    end_charged_custody(db, principal)
    db.commit()
    logger.warning("rotation of charged root %s recorded by %s: kcv=%s", principal, operator_id,
                   kcv[:8])
    return {"principal_id": principal, "kcv": kcv}


def _rotation(db: Session, principal: str):
    from origin.models.key_custody import ChargedRootRotation
    return db.get(ChargedRootRotation, str(principal))


def _grant_live(db: Session, grant_id: Optional[str]) -> bool:
    from origin.models.authority_ledger import AuthorityJobGrant

    row = db.get(AuthorityJobGrant, grant_id) if grant_id else None
    if row is None or row.state != _ACTIVE:
        return False
    try:
        return parse_time(row.expires_at) > datetime.now(timezone.utc)
    except ValueError:
        return False


def charged_split_open(db: Session, principal: str) -> bool:
    """Is a charged root's split still open (reviews 31 and 32)? Only while step 21's rotation is
    recorded for it, Origin holds no share for it or only a pending one, and the record has not
    been spent: no grant is bound to it yet, or the one bound to it (the first custody grant made
    after the record, two hours at most) still lives. Once that grant ends, or the share is
    activated, the split is closed until a new record of a fresh kcv."""
    from origin.models.key_custody import KeyCustodyShare

    rot = _rotation(db, principal)
    if rot is None:
        return False
    share = db.get(KeyCustodyShare, principal)
    if share is not None and not share.rekey_pending:
        return False
    return rot.grant_id is None or _grant_live(db, rot.grant_id)


def charged_release_open(db: Session, principal: str) -> bool:
    """May a charged root's share be released now (reviews 31 and 32)? Only while its split is
    open under its live grant, and the pending share Origin holds is the recorded rotated key's
    and was written after the record: the split's read-back, never a share held before."""
    from origin.models.key_custody import KeyCustodyShare

    rot = _rotation(db, principal)
    share = db.get(KeyCustodyShare, principal)
    return (rot is not None and charged_split_open(db, principal) and rot.grant_id is not None
            and bool(rot.share_written) and share is not None and share.kcv == rot.kcv)


def charged_grant_allowed(db: Session, principal: str) -> Optional[str]:
    """Why the operator may not grant `platform.custody` over this charged root now, or None
    (review 32): one grant per record, while its split is open."""
    rot = _rotation(db, principal)
    if rot is None:
        return ("no rotation is recorded for this charged root: run step 21, then record its "
                "rotated key's kcv (POST /oracle/charged-roots/{principal}/rotation)")
    if rot.grant_id is not None:
        return ("this rotation record's split was already granted; once that grant ends, a new "
                "record of a fresh kcv is needed (run step 21 again)")
    if not charged_split_open(db, principal):
        return "Origin holds an activated share of this charged root: its split is done"
    return None


def bind_charged_grant(db: Session, principal: str, grant_id: str) -> bool:
    """Bind `grant_id` to this charged root's record, if no grant is bound yet: one conditional
    update, so of two grants racing past the check only one binds (review 35). True if it did."""
    from sqlalchemy import update

    from origin.models.key_custody import ChargedRootRotation

    result = db.execute(update(ChargedRootRotation)
                        .where(ChargedRootRotation.principal_id == str(principal),
                               ChargedRootRotation.grant_id.is_(None))
                        .values(grant_id=grant_id))
    db.commit()
    db.expire_all()
    return result.rowcount == 1


def note_charged_share_written(db: Session, principal: str) -> None:
    """A share of the recorded kcv was just written for this charged root, under its split."""
    rot = _rotation(db, principal)
    if rot is not None and not rot.share_written:
        rot.share_written = True
        db.commit()


def charged_root_shares(db: Session) -> dict:
    """Step 23's check (review 32): every charged root Origin knows and its share's state, as
    counts and ids. `activated` is done; `pending` is a split not activated (re-run step 21 and
    record a fresh kcv); `none` holds no share (not split: its key was removed, or the split has
    not run)."""
    from origin.models.authority_ledger import AuthorityNode
    from origin.models.key_custody import KeyCustodyShare

    rc = reach(db)
    out = {"activated": [], "pending": [], "none": []}
    for n in db.query(AuthorityNode).filter(AuthorityNode.part_removed_seq.isnot(None)):
        if not charged_root(rc, n.node_id):
            continue
        share = db.get(KeyCustodyShare, n.node_id)
        state = "none" if share is None else ("pending" if share.rekey_pending else "activated")
        out[state].append(n.node_id)
    # Each pending split's case (review 35): a share written under the record and never released
    # since is a read-back that failed (Mantle left the key whole: the same-kcv remedy); one
    # released since may also be an activation that failed (Mantle's log says "is split, but
    # Origin was not told it is active": `--combine` within the grant, never a re-record).
    from origin.models.key_custody import KeyCustodyRelease
    detail = {}
    for pid in out["pending"]:
        rot = _rotation(db, pid)
        released = rot is not None and db.query(KeyCustodyRelease).filter(
            KeyCustodyRelease.principal_id == pid,
            KeyCustodyRelease.released_at >= rot.recorded_time).first() is not None
        detail[pid] = {"share_written": bool(rot and rot.share_written),
                       "released_since_record": bool(released)}
    return {**{k: sorted(v) for k, v in out.items()},
            **{f"{k}_count": len(v) for k, v in out.items()},
            "pending_detail": detail}


def end_charged_custody(db: Session, principal: str) -> int:
    """The split of a charged root's key read back and was activated: every live
    `platform.custody` grant over it is revoked, as the operator's narrowing. Returns how many."""
    from origin.models.authority_ledger import AuthorityJobGrant
    from origin.services.platform_settings_service import settings as _ps

    try:
        operator = str(_ps.get("platform.operator_id") or "")
    except Exception:  # noqa: BLE001 — no settings: no operator to revoke as
        operator = ""
    if not operator:
        return 0
    n = 0
    for row in db.query(AuthorityJobGrant).filter(
            AuthorityJobGrant.job == NON_PERSON_CUSTODY_JOB,
            AuthorityJobGrant.principal == principal,
            AuthorityJobGrant.state == _ACTIVE).all():
        revoke_job_grant(db, row.grant_id, operator, f"split-activated:{principal}")
        n += 1
    return n


def principal_kind(rc: "Reach", principal: str) -> str:
    """What a key principal is, by Origin's replica (reviews 27 and 28): `person` (an Origin
    account), `collection_key` (`ck:<collection>`), `platform` (`platform_principals`), `root` (a
    node the replica knows with no creation parent: a top-level collection or artifact, whose
    master key keys its legacy content), `member` (a node with a creation parent), or
    `unknown`."""
    from origin.services.authority_reach import collection_key_collection

    if collection_key_collection(principal) is not None:
        return "collection_key"
    if rc.r.is_person(principal):
        return "person"
    if principal in platform_principals():
        return "platform"
    if rc.r.root_entry(principal) is not None or rc.r.node(principal) is not None:
        # A node with a creation parent is a member, whose content is keyed under its root's
        # key or its collection's, not under a master key of its own (review 28, I2).
        return "member" if rc.origin_parent(principal) is not None else "root"
    return "unknown"


def operator_job_grant(db: Session, *, job: str, hours: int, collections: list,
                       operator_id: str, ref: str, principal: Optional[str] = None) -> dict:
    """The operator grants a job for the platform's own principal, or `platform.custody` over a
    non-person principal's key (`non_person_principal`)."""
    from origin import service_identity
    system = service_identity.get_system_principal_id()
    most = 24 * 30
    if principal is not None:
        if job != NON_PERSON_CUSTODY_JOB or collections:
            raise EntryRefused(f"over another principal the operator grants only "
                               f"{NON_PERSON_CUSTODY_JOB}, over its key alone", 400)
        system = non_person_principal(db, principal)
        if charged_root(reach(db), principal):
            # Review 31: only over the key step 21 rotated, recorded first, and only for the
            # split and its read-back.
            why = charged_grant_allowed(db, principal)
            if why:
                raise EntryRefused(why, 409)
            most = CHARGED_CUSTODY_MAX_HOURS
    if not system:
        raise EntryRefused("no platform system principal on this node", 409)
    until = datetime.now(timezone.utc) + timedelta(hours=max(1, min(int(hours), most)))
    gid = "jg-" + secrets.token_hex(8)
    receipt = append(db, {"kind": "job_grant", "grant_id": gid, "job": job, "principal": system,
                          "collections": list(collections), "expires_at": until.isoformat(),
                          "state": _ACTIVE}, actor=Actor(operator_id, "operator", ref),
                     submitted_jti=f"console:{ref}")
    if most == CHARGED_CUSTODY_MAX_HOURS and principal is not None:
        # The one grant this record's split runs under. A grant that lost the race to bind is
        # revoked at once and refused.
        if not bind_charged_grant(db, principal, gid):
            revoke_job_grant(db, gid, operator_id, f"unbound:{principal}")
            raise EntryRefused("another custody grant is already bound to this rotation record; "
                               "this one is revoked", 409)
    return receipt


def revoke_job_grant(db: Session, grant_id: str, operator_id: str, ref: str) -> Optional[dict]:
    from origin.models.authority_ledger import AuthorityJobGrant
    row = db.get(AuthorityJobGrant, grant_id)
    if row is None:
        raise EntryRefused("no such job grant", 404)
    v = job_grant_view(row)
    return append(db, _job_grant_body(v, "revoked"),
                  actor=Actor(operator_id, "operator", ref), submitted_jti=f"console:{ref}")


def retire_root(db: Session, principal_id: str, operator_id: str, ref: str) -> list:
    """The operator clears a planted root or node so its id can be created again: every live
    allow grant on it revoked, every edge to or from it removed, then the root and node retired,
    each the operator's own entry. Returns the receipts (none when nothing is there)."""
    receipts = []
    actor = Actor(operator_id, "operator", ref)
    from origin.services.platform_settings_service import settings as _ps
    try:
        pinned = _ps.get("platform.authority_collection_id")
    except Exception:  # noqa: BLE001 — no settings: nothing pinned
        pinned = None
    if pinned and str(pinned) == principal_id:
        raise EntryRefused("this is the pinned Authorities collection; re-pin first", 409)
    # Its planted denies go first, by the operator's settling, then its live allow grants.
    for g in db.query(AuthorityGrant).filter(AuthorityGrant.resource_id == principal_id,
                                             AuthorityGrant.state == "active",
                                             AuthorityGrant.effect == "deny").all():
        cur = _grant_of(g)
        receipts.append(append(db, {
            "kind": "grant", "grant_id": cur.id, "grantee_id": cur.grantee_id,
            "grantee_type": cur.grantee_type, "resource_id": cur.resource_id,
            "actions": sorted(cur.actions), "effect": "deny", "state": "retired",
            "expires_at": cur.expires_at, "target": None, "max_claims": None},
            actor=actor, submitted_jti=f"console:{ref}", retiring=principal_id))
    for g in db.query(AuthorityGrant).filter(AuthorityGrant.resource_id == principal_id,
                                             AuthorityGrant.state == "active",
                                             AuthorityGrant.effect == "allow").all():
        cur = _grant_of(g)
        receipts.append(append(db, {
            "kind": "grant", "grant_id": cur.id, "grantee_id": cur.grantee_id,
            "grantee_type": cur.grantee_type, "resource_id": cur.resource_id,
            "actions": sorted(cur.actions), "effect": cur.effect, "state": "revoked",
            "expires_at": cur.expires_at,
            "target": ({"kind": cur.target_kind, "digest": cur.target_digest}
                       if cur.target_kind else None),
            "max_claims": cur.max_claims}, actor=actor, submitted_jti=f"console:{ref}"))
    edges = (db.query(AuthorityEdge).filter((AuthorityEdge.src == principal_id)
                                            | (AuthorityEdge.dst == principal_id)).all())
    for e in edges:
        receipts.append(append(db, {"kind": "edge.remove", "src": e.src, "dst": e.dst},
                               actor=actor, submitted_jti=f"console:{ref}"))
    r = append(db, {"kind": "root.retire", "principal_id": principal_id}, actor=actor,
               submitted_jti=f"console:{ref}")
    if r.get("seq") is not None and r.get("outcome") == "appended":
        receipts.append(r)
    _retire_key_shares(db, principal_id)
    return receipts


def _retire_key_shares(db: Session, principal_id: str) -> None:
    """What a retired id owns at Origin goes with it (review 16, I4): its live key shares, its own
    master key's and its collection key's (`ck:<id>`). An id created again after the retire starts
    with no share, so it inherits no key. The share history stays, as the record of what was."""
    from origin.models.key_custody import KeyCustodyShare
    for pid in (principal_id, f"ck:{principal_id}"):
        row = db.get(KeyCustodyShare, pid)
        if row is not None:
            db.delete(row)
            logger.warning("retired id %s: its key share %s is removed", principal_id, pid)
    db.commit()


def resolve_unconfirmed(db: Session, seq: int, decision: str, operator_id: str,
                        ref: str) -> dict:
    """The operator settles an unconfirmed entry: `withdraw` appends the narrowing inverse as the
    operator's entry; `keep` records that the write is to stand. Either way the entry is marked
    resolved, so Mantle's due withdrawal of it clears (410)."""
    row = db.get(AuthorityEntry, int(seq))
    if row is None or row.confirmed or row.resolved_by:
        raise EntryRefused(f"entry {seq} is not pending", 409)
    receipt = None
    if decision == "withdraw":
        b = json.loads(row.body)
        if row.kind == "grant":
            receipt = revoke_entry(db, seq, operator_id, ref) if b.get("state") == "active" \
                and b.get("effect") == "allow" else _withdraw_deny(db, row, b, operator_id, ref)
        elif row.kind == "edge.add":
            receipt = revoke_entry(db, seq, operator_id, ref)
    elif decision != "keep":
        raise EntryRefused("decision is withdraw or keep", 400)
    row = db.get(AuthorityEntry, int(seq))
    row.resolved_by, row.resolved_at = operator_id, datetime.now(timezone.utc)
    db.commit()
    return {"seq": int(seq), "decision": decision, "receipt": receipt}


def _withdraw_deny(db: Session, row, b: dict, operator_id: str, ref: str) -> Optional[dict]:
    """An unconfirmed deny (its write never committed at Mantle), withdrawn by the operator."""
    cur = db.get(AuthorityGrant, b["grant_id"])
    if cur is None or cur.seq != row.seq:
        return None
    return append(db, {**b, "state": "retired"}, actor=Actor(operator_id, "operator", ref),
                  submitted_jti=f"console:{ref}", compensates=row.seq, settle=True)


def decide(db: Session, ctx: Context, body: dict) -> Optional[str]:
    """Why `ctx.actor` may make this change (a short reason), None when it changes nothing, or
    `EntryRefused`."""
    b = normalise(body)
    ctx.db = db
    if ctx.kind == LINK_CLAIM and b["kind"] != "link":
        raise EntryRefused("a link claim makes a link entry and nothing else")
    if b["kind"] == "link":
        return _decide_link(reach(db), ctx, b)
    if ctx.kind == "background":
        return _decide_background(db, ctx, b)
    if ctx.compensates is not None:
        return _decide_compensation(db, ctx, b)
    if ctx.kind == "operator":
        return _decide_operator(reach(db), ctx, b)
    if ctx.kind == "narrowed":
        return _decide_narrowed(reach(db), ctx, b)
    if ctx.kind == PERSONA:
        return _decide_persona(reach(db), ctx, b)
    return _DECIDE[b["kind"]](reach(db), ctx, b)


def _decide_background(db: Session, ctx: Context, b: dict) -> Optional[str]:
    """A background delegation (the system principal's `ledger.retry` job) makes no change of its
    own (review 16). It restates what Origin already holds (answered unchanged), or re-submits
    Mantle's outstanding withdrawal of a secondary edge, within the collections its job grant
    lists. It never narrows a mask, demotes or removes a creation edge, or retires a grant: an
    unconfirmed entry like that is the operator's to resolve (`resolve_unconfirmed`)."""
    if ctx.compensates is None:
        why = _DECIDE[b["kind"]](reach(db), ctx, b)
        if why is None:
            return None
        raise EntryRefused("a background delegation makes no change of its own; it only "
                           "re-submits what was already decided")
    row = db.get(AuthorityEntry, int(ctx.compensates))
    orig = json.loads(row.body) if row is not None else {}
    if row is None or row.kind != "edge.add" or orig.get("origin"):
        raise EntryRefused("a background delegation re-submits only the withdrawal of a "
                           "secondary edge; anything else unconfirmed is the operator's to "
                           "resolve")
    if orig.get("src") not in ctx.collections:
        raise EntryRefused("a background delegation acts only within the collections its job "
                           "grant lists")
    return _decide_compensation(db, ctx, b)


#: The actor kind of a persona's own delegation (`use_verdict.verify_persona_credential`, kind
#: `person`): the server delegation a persona calls Mantle on for its person (review 26, L5).
PERSONA = "persona"


def _new_account_grant_id(operator: str, member: str, person_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL,
                          f"agience://new-accounts-receive/{operator}/{member}/{person_id}"))


def new_account_grant_bodies(db: Session, person_id: str, operator: str,
                             rc: Optional[Reach] = None) -> list:
    """The grant bodies `person_id` receives and does not hold yet, one per member, each with a
    stable id, so asking twice grants once."""
    rc = rc or reach(db)
    out = []
    for member, acts in _new_account_list(rc, operator):
        gid = _new_account_grant_id(operator, member, person_id)
        prior = rc.r.grant(gid)
        if prior is not None and prior.state == _ACTIVE:
            continue
        out.append({"kind": "grant", "grant_id": gid, "grantee_id": str(person_id),
                    "grantee_type": "user", "resource_id": member, "actions": sorted(acts),
                    "effect": "allow", "state": _ACTIVE, "expires_at": None, "target": None,
                    "max_claims": None})
    return out


def _operator() -> str:
    from origin.services.platform_settings_service import settings as _ps
    return str(_ps.get("platform.operator_id") or "")


def grant_new_account(db: Session, person_id: str, ref: str) -> list:
    """Append, as the operator's own entries, what `person_id` receives from the operator's "New
    accounts receive" collection. Returns the receipts; none when there is no operator, no such
    collection, or all are already held."""
    operator = _operator()
    if not operator:
        return []
    return [append(db, body, actor=Actor(operator, "operator", ref), submitted_jti=f"new:{ref}")
            for body in new_account_grant_bodies(db, person_id, operator)]


def _definitions_grant_id(operator: str, collection: str, system: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL,
                          f"agience://operator-definitions/{operator}/{collection}/{system}"))


def definitions_grant_body(db: Session, operator: str, rc: Optional[Reach] = None) -> Optional[dict]:
    """The definitions publisher's grant body, with a stable id, or None when it is held already
    or cannot be made here."""
    rc = rc or reach(db)
    target = _definitions_target(rc, operator)
    if target is None:
        return None
    coll, system = target
    gid = _definitions_grant_id(operator, coll, system)
    prior = rc.r.grant(gid)
    if prior is not None and prior.state == _ACTIVE:
        return None
    return {"kind": "grant", "grant_id": gid, "grantee_id": system, "grantee_type": "user",
            "resource_id": coll, "actions": sorted(DEFINITIONS_ACTIONS), "effect": "allow",
            "state": _ACTIVE, "expires_at": None, "target": None, "max_claims": None}


def grant_definitions_publisher(db: Session, ref: str) -> list:
    """Append, as the operator's own entry, the system principal's create grant on the platform
    operators' collection. Returns the receipts; none when it is held already or cannot be made."""
    operator = _operator()
    if not operator:
        return []
    body = definitions_grant_body(db, operator)
    if body is None:
        return []
    return [append(db, body, actor=Actor(operator, "operator", ref), submitted_jti=f"defs:{ref}")]


# -- applying an entry to the replica ------------------------------------------------------------

def _node(db: Session, node_id: str, created_by: str, seq: int) -> None:
    if db.get(AuthorityNode, node_id) is None:
        db.add(AuthorityNode(node_id=node_id, created_by=created_by, seq=seq, member=False))
        db.flush()


def _unmake(db: Session, node_id: str, withdrawn: int) -> None:
    """A withdrawn creation edge leaves its node as it was before that entry: unseen when the
    entry made it, else no member. A node left a member with no creation edge reads as deleted
    (`Reach.gone`), and a deleted node takes no edge, so a create that lost a race at Mantle could
    never be made again under the same id."""
    node = db.get(AuthorityNode, node_id)
    if node is None:
        return
    if node.seq == withdrawn:
        db.delete(node)
    else:
        node.member = False
    db.flush()


def _alert_job_grant(db: Session, b: dict, seq: int, actor: str, why: str) -> None:
    """Every job grant made raises an operator alert (review 9, H2): a job may now open the key it
    names while the person is away."""
    if b.get("state") != _ACTIVE:
        return
    from origin.models.authority_ledger import OperatorAlert
    detail = (f"job {b['job']} granted over {b['principal']} "
              f"(collections {','.join(b['collections']) or 'none'}) until {b['expires_at']} "
              f"by {actor} (entry {seq}, {why})")
    db.add(OperatorAlert(kind="job_grant", seq=seq, resource_id=b["grant_id"],
                         subject=b["principal"], actor=actor, detail=detail))
    logger.warning("operator alert job_grant: %s", detail)
    db.commit()


def _one_seed_batch(db: Session, jti: str, batch: Optional[str]) -> None:
    """A seed credential writes one batch: the first it opened (review 11)."""
    from origin.models.key_custody import SeedCredential

    row = db.get(SeedCredential, jti)
    if row is None:
        return
    if row.first_batch is None:
        row.first_batch = batch
        db.commit()
    elif row.first_batch != batch:
        raise EntryRefused("a seed credential writes one batch; mint another for another pass")


def _in_seed_plan(db: Session, jti: str, body: dict) -> None:
    """A seed credential makes only the entries its pass planned when it was minted (review 25,
    M4), each named by `body_digest`; a seed minted with no plan makes none."""
    import json as _json

    from origin.models.key_custody import SeedCredential

    row = db.get(SeedCredential, jti)
    plan = set(_json.loads(row.plan or "[]")) if row is not None else set()
    if body_digest(body) not in plan:
        raise EntryRefused("this entry is outside the seed's plan: a seed makes only the entries "
                           "its pass planned when it was minted")


def _alert_seed_grant(db: Session, b: dict, seq: int, ref: str) -> None:
    """Every grant made on a seed credential raises an operator alert (review 25, M4)."""
    from origin.models.authority_ledger import OperatorAlert

    detail = (f"seed {ref}: {b['grantee_type']} {b['grantee_id']} granted "
              f"{','.join(b.get('actions', ()))} ({b.get('effect')}) on {b['resource_id']} "
              f"(entry {seq})")
    db.add(OperatorAlert(kind="seed_grant", seq=seq, resource_id=b["grant_id"],
                         subject=b["grantee_id"], actor=ref, detail=detail))
    db.commit()
    logger.warning("operator alert seed_grant: %s", detail)


def _alert(db: Session, b: dict, seq: int, actor: str, why: str, *, bootstrap: bool = False,
           ref: str = "") -> None:
    """Raise the operator alerts this appended entry calls for (John, 2026-11-02): a live allow
    grant carrying Admin, and any live allow grant on the Authorities collection Origin has
    pinned (a platform-admin appointment, or a grant on its way to one). Recorded in
    `operator_alerts`, which the console lists, and logged. An alert never refuses the entry."""
    if b.get("kind") == "job_grant":
        _alert_job_grant(db, b, seq, actor, why)
        return
    if b.get("kind") != "grant" or b.get("effect") != "allow" or b.get("state") != _ACTIVE:
        return
    from origin.models.authority_ledger import OperatorAlert
    from origin.services.platform_settings_service import settings as platform_settings

    try:
        authorities = platform_settings.get("platform.authority_collection_id")
    except Exception:  # noqa: BLE001 — no settings loaded: no appointment to name
        authorities = None
    if str(why or "").startswith("the creation grant") and not (
            authorities and b["resource_id"] == str(authorities)):
        return                           # a creator's own grant, in the batch that created it
    kinds = []
    platform = bool(authorities) and b["resource_id"] == str(authorities)
    if "admin" in b.get("actions", ()):
        if bootstrap and not platform:
            # A bootstrap states hundreds of grants: one summary per bootstrap credential, its
            # count kept current, and the platform-relevant ones raised on their own below.
            _bootstrap_summary(db, b, seq, actor, ref)
        else:
            kinds.append("admin_grant")
    if platform:
        kinds.append("platform_admin")
    for kind in kinds:
        detail = (f"{b['grantee_type']} {b['grantee_id']} holds {','.join(b['actions'])} on "
                  f"{b['resource_id']} (entry {seq}, {why})")
        db.add(OperatorAlert(kind=kind, seq=seq, resource_id=b["resource_id"],
                             subject=b["grantee_id"], actor=actor, detail=detail))
        logger.warning("operator alert %s: %s", kind, detail)
    if kinds:
        db.commit()


def _bootstrap_summary(db: Session, b: dict, seq: int, actor: str, ref: str) -> None:
    from origin.models.authority_ledger import OperatorAlert

    key = f"bootstrap:{ref}"
    row = (db.query(OperatorAlert).filter(OperatorAlert.kind == "bootstrap_admin_summary",
                                          OperatorAlert.resource_id == key).first())
    if row is None:
        row = OperatorAlert(kind="bootstrap_admin_summary", seq=seq, resource_id=key,
                            subject="", actor=actor, detail="")
        db.add(row)
        count = 0
    else:
        count = int((row.detail or "0").split(" ", 1)[0] or 0)
    count += 1
    row.detail = (f"{count} grant(s) carrying Admin stated by bootstrap credential {ref} "
                  f"(last: {b['grantee_id']} on {b['resource_id']}, entry {seq})")
    db.commit()


def pinned_admin_alerts(db: Session, collection_id: str, operator_id: str) -> int:
    """Pinning `collection_id` as the Authorities collection appoints every person holding live
    Admin on it: one platform_admin alert each. Returns how many."""
    from origin.models.authority_ledger import OperatorAlert

    admins = collection_admins(db, collection_id)
    for person in admins:
        db.add(OperatorAlert(kind="platform_admin", seq=0, resource_id=collection_id,
                             subject=person, actor=operator_id,
                             detail=f"{person} is a platform admin: {collection_id} was pinned as "
                                    f"the Authorities collection"))
        logger.warning("operator alert platform_admin: %s on pinned %s", person, collection_id)
    db.commit()
    return len(admins)


def collection_admins(db: Session, collection_id: str) -> list:
    """Every person holding a live, unexpired allow grant carrying Admin on the collection."""
    from origin.services.authority_reach import unexpired

    rc = reach(db)
    out = []
    for g in db.query(AuthorityGrant).filter(AuthorityGrant.resource_id == collection_id,
                                             AuthorityGrant.state == _ACTIVE,
                                             AuthorityGrant.effect == "allow",
                                             AuthorityGrant.grantee_type == "user"):
        if "admin" in (g.actions or "").split(",") and unexpired(g.expires_at) \
                and rc.r.is_person(g.grantee_id) and g.grantee_id not in out:
            out.append(g.grantee_id)
    return sorted(out)


def collection_view(db: Session, collection_id: str) -> Optional[dict]:
    """Origin's own view of a collection: its root and node as the replica holds them, and who
    holds Admin. None when the replica does not know it."""
    rc = reach(db)
    node = rc.r.node(collection_id)
    if node is None:
        return None
    return {"collection_id": collection_id, "root": rc.r.root_entry(collection_id),
            "created_by": node.get("created_by"), "admins": collection_admins(db, collection_id)}


def alerts(db: Session, *, include_acknowledged: bool = False) -> list:
    from origin.models.authority_ledger import OperatorAlert

    q = db.query(OperatorAlert)
    if not include_acknowledged:
        q = q.filter(OperatorAlert.acknowledged_at.is_(None))
    return [{"id": a.id, "kind": a.kind, "seq": a.seq, "resource_id": a.resource_id,
             "subject": a.subject, "actor": a.actor, "detail": a.detail,
             "created_time": _aware(a.created_time).isoformat(),
             "acknowledged_by": a.acknowledged_by}
            for a in q.order_by(OperatorAlert.id)]


def acknowledge_alert(db: Session, alert_id: int, operator_id: str) -> bool:
    from origin.models.authority_ledger import OperatorAlert

    a = db.get(OperatorAlert, int(alert_id))
    if a is None:
        return False
    if a.acknowledged_at is None:
        a.acknowledged_by, a.acknowledged_at = operator_id, datetime.now(timezone.utc)
        db.commit()
    return True


def _apply(db: Session, b: dict, seq: int, ctx: Context) -> None:
    kind = b["kind"]
    creator = "" if ctx.bootstrap else ctx.actor
    if kind == "grant":
        if ctx.bootstrap:
            _node(db, b["resource_id"], "", seq)
        row = db.get(AuthorityGrant, b["grant_id"])
        if row is None:
            row = AuthorityGrant(grant_id=b["grant_id"], created_by=creator,
                                 claimed_from=ctx.claimed_from)
            db.add(row)
        row.grantee_id, row.grantee_type = b["grantee_id"], b["grantee_type"]
        row.resource_id, row.actions = b["resource_id"], ",".join(b["actions"])
        row.effect, row.state, row.expires_at = b["effect"], b["state"], b["expires_at"]
        t = b.get("target") or {}
        row.target_kind, row.target_digest = t.get("kind"), t.get("digest")
        row.max_claims = b.get("max_claims")
        row.name = b.get("name")
        row.seq = seq
    elif kind == "edge.add":
        if ctx.bootstrap:
            _node(db, b["src"], "", seq)
            _node(db, b["dst"], "", seq)
        elif b["origin"]:
            _node(db, b["dst"], creator, seq)            # its creation
        if b["origin"]:
            db.get(AuthorityNode, b["dst"]).member = True
        row = db.get(AuthorityEdge, (b["src"], b["dst"]))
        if row is not None and row.origin and not b["origin"] and ctx.compensates is None:
            # A demotion (an older Origin took one; this one refuses it, review 30) deleted its
            # member as a removal does: charged the same way, as `replay` and 0029 charge it.
            _charge(db, b["src"], seq)
        if row is None:
            row = AuthorityEdge(src=b["src"], dst=b["dst"], added_by=creator)
            db.add(row)
        row.origin = b["origin"]
        row.propagate = None if b["propagate"] is None else json.dumps(b["propagate"])
        row.seq = seq
    elif kind == "edge.remove":
        row = db.get(AuthorityEdge, (b["src"], b["dst"]))
        if row is not None:
            if row.origin and ctx.compensates is None:
                # A node under a root goes (review 29, M1): its root's master key opens for its own
                # principal alone, for good. The withdrawal of a creation whose write never
                # committed removes nothing of the root, and charges nothing (review 31).
                _charge(db, b["src"], seq)
            db.delete(row)
            if row.origin and ctx.compensates is not None:
                _unmake(db, b["dst"], int(ctx.compensates))
    elif kind == "root.confirm_empty":
        node = db.get(AuthorityNode, b["principal_id"])
        if node is not None:
            node.confirmed_empty_seq = seq
    elif kind == "drop_key":
        return                              # retired: an old entry applies nothing
    elif kind == "link":
        return                              # no reach: the person's identities record it
    elif kind == "job_grant":
        from origin.models.authority_ledger import AuthorityJobGrant
        row = db.get(AuthorityJobGrant, b["grant_id"])
        if row is None:
            row = AuthorityJobGrant(grant_id=b["grant_id"], created_by=creator)
            db.add(row)
        row.job, row.principal = b["job"], b["principal"]
        row.collections, row.expires_at = json.dumps(b["collections"]), b["expires_at"]
        row.reach = json.dumps(b["reach"]) if b.get("reach") else None
        row.actions = json.dumps(b["actions"]) if b.get("actions") else None
        row.state, row.seq = b["state"], seq
        if row.state != _ACTIVE and is_agent_window_job(row.job):
            # An agent window's grant ends: every approval made under it ends with it (FR-032).
            from origin.services.agent_sessions import revoke_approvals
            revoke_approvals(db, grant_id=row.grant_id)
    elif kind == "key":
        from origin.models.authority_ledger import AuthorityKey
        row = db.get(AuthorityKey, b["grant_id"])
        if row is None:
            row = AuthorityKey(grant_id=b["grant_id"], created_by=creator)
            db.add(row)
        row.token_hash, row.hint, row.name = b["token_hash"], b["hint"], b["name"]
        row.agent, row.expires_at = b.get("agent"), b["expires_at"]
        row.state, row.seq = b["state"], seq
    elif kind == "root.retire":
        for model in (AuthorityRoot, AuthorityNode):
            row = db.get(model, b["principal_id"])
            if row is not None:
                db.delete(row)
        db.flush()
    else:
        _node(db, b["principal_id"], creator, seq)
        db.add(AuthorityRoot(principal_id=b["principal_id"], root_id=b["root_id"],
                             registered_by=creator, seq=seq))


def _charge(db: Session, src: str, seq: int) -> None:
    """Charge the root `src` sits under now with entry `seq`'s removal of a part of it."""
    node = db.get(AuthorityNode, Reach(SqlReplica(db)).root_of(src))
    if node is not None:
        node.part_removed_seq = seq


def _last_seq_for(db: Session, b: dict) -> Optional[int]:
    kind = b["kind"]
    if kind == "grant":
        row = db.get(AuthorityGrant, b["grant_id"])
    elif kind == "edge.add":
        row = db.get(AuthorityEdge, (b["src"], b["dst"]))
    elif kind == "root":
        row = db.get(AuthorityRoot, b["principal_id"])
    elif kind == "job_grant":
        from origin.models.authority_ledger import AuthorityJobGrant
        row = db.get(AuthorityJobGrant, b["grant_id"])
    elif kind == "link":
        row = _last_link(db, b["provider"], b["subject"])
    else:
        row = None
    return row.seq if row is not None else None


# -- hashing and co-signing -----------------------------------------------------------------------

def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def current_kid() -> str:
    from origin.key_manager import get_key_id
    return get_key_id()


def cosign(db: Session, digest: str) -> str:
    """Origin's RS256 signature over the entry hash, and the public key recorded by kid so the
    entry still verifies after the key is rotated."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    from origin.key_manager import get_private_key_pem, get_public_key_pem

    kid = current_kid()
    if db.get(AuthoritySigningKey, kid) is None:
        db.add(AuthoritySigningKey(kid=kid, public_pem=get_public_key_pem()))
    key = _signing_key(get_private_key_pem())
    return _b64u(key.sign(digest.encode("ascii"), padding.PKCS1v15(), hashes.SHA256()))


@functools.lru_cache(maxsize=4)
def _signing_key(pem: str):
    """The private key parsed from its PEM, once per PEM: a rotated key is a new PEM."""
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(pem.encode(), password=None)


def verify_cosignature(digest: str, signature: str, public_pem: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    key = serialization.load_pem_public_key(public_pem.encode())
    try:
        key.verify(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)),
                   digest.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError):
        return False


def head(db: Session) -> Tuple[int, str]:
    row = db.query(AuthorityEntry).order_by(AuthorityEntry.seq.desc()).first()
    return (row.seq, row.entry_hash) if row else (0, GENESIS)


def _receipt(row: AuthorityEntry, outcome: str) -> dict:
    """The receipt, with the ledger's head at answer time (`head_seq`), which Mantle records
    and checks never goes backwards."""
    from sqlalchemy.orm import object_session
    db = object_session(row)
    head_seq = head(db)[0] if db is not None else row.seq
    return {"outcome": outcome, "seq": row.seq, "entry_hash": row.entry_hash,
            "prev_hash": row.prev_hash, "signature": row.signature, "kid": row.kid,
            "head_seq": head_seq}


@dataclass(frozen=True)
class Actor:
    subject: str
    kind: str
    ref: str
    scopes: tuple = ()
    #: A background delegation's collections, as its job grant lists them (review 16).
    collections: tuple = ()


def key_actor(db: Session, token: str) -> Actor:
    """The actor of an entry Mantle submits for an agent acting on a grant key: the key's id, of
    kind `GRANT_KEY`, found by the SHA-256 of the token against the key entry Origin holds. What
    it may change is what its members reach, each bounded by what the key's issuer holds now and
    by the issuer's denies (`Reach.grants`). A key Origin never minted is not
    a credential it recognises (401); a revoked or ended one is refused (403)."""
    from origin.models.authority_ledger import AuthorityKey
    from prism.trust.rules import GRANT_KEY

    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    row = db.query(AuthorityKey).filter(AuthorityKey.token_hash == digest).first()
    if row is None:
        raise EntryRefused("a grant key Origin did not mint changes nothing here; mint it at "
                           "Origin's own page", 401)
    if row.state != _ACTIVE or not unexpired(row.expires_at):
        raise EntryRefused("the grant key is revoked or has ended", 403)
    return Actor(row.grant_id, GRANT_KEY, f"key:{row.grant_id}")


def append(db: Session, body: dict, *, actor: Actor, submitted_jti: str = "",
           bootstrap: bool = False, proof: Optional[dict] = None,
           compensates: Optional[int] = None, window_ids: Optional[list] = None,
           batch: Optional[str] = None, submitted_by: Optional[str] = None,
           settle: bool = False, retiring: Optional[str] = None,
           person_proved: bool = False) -> dict:
    """Decide, append, co-sign and apply one entry. Returns its receipt
    (`{"outcome": "appended" | "unchanged", "seq", "entry_hash", "prev_hash", "signature",
    "kid"}`; an unchanged edge removal has no seq)."""
    b = normalise(body)
    if not bootstrap and compensates is None and actor.kind not in ("operator",):
        batch = open_batch(db, batch, actor.ref)
    if actor.kind == "seed" and compensates is None:
        _one_seed_batch(db, actor.ref, batch)
        _in_seed_plan(db, actor.ref, body)
    for _ in range(3):
        ctx = Context(actor=actor.subject, kind=actor.kind, ref=actor.ref, bootstrap=bootstrap,
                      proof=proof, compensates=compensates, batch=batch, settle=settle,
                      retiring=retiring, person_proved=person_proved,
                      scopes=tuple(getattr(actor, "scopes", ()) or ()),
                      collections=tuple(getattr(actor, "collections", ()) or ()))
        if bootstrap:
            _bootstrap_allowed(db, b, window_ids)
        why = decide(db, ctx, b)
        if compensates is not None and ctx.restored is not None:
            b = ctx.restored                  # what is appended is the row's prior state
        if why is None:
            seq = _last_seq_for(db, b)
            row = db.get(AuthorityEntry, seq) if seq else None
            if row is None:
                return {"outcome": "unchanged", "seq": None, "batch": batch}
            return {**_receipt(row, "unchanged"), "batch": batch}
        last, prev = head(db)
        seq = last + 1
        kid = current_kid()
        digest = entry_hash(seq=seq, prev_hash=prev, body=b, actor=actor.subject,
                            credential_kind=actor.kind, credential_ref=actor.ref,
                            bootstrap=bootstrap, compensates=compensates, kid=kid,
                            claimed_from=ctx.claimed_from)
        signature = cosign(db, digest)
        row = AuthorityEntry(seq=seq, kind=b["kind"], body=canonical(b), actor=actor.subject,
                             credential_kind=actor.kind, credential_ref=actor.ref,
                             bootstrap=bool(bootstrap), compensates=compensates,
                             claimed_from=ctx.claimed_from, submitted_jti=submitted_jti or "", body_sha256=body_digest(b),
                             prev_hash=prev, entry_hash=digest, signature=signature, kid=kid,
                             # A bootstrap restates what is written; a withdrawal is final.
                             confirmed=(bool(bootstrap) or compensates is not None
                                        or actor.kind in ("operator", ORIGIN_PAGE,
                                                          ORIGIN_SESSION, LINK_CLAIM)),
                             batch=batch, submitted_by=submitted_by,
                             row_key=row_key_of(b["kind"], b), edge_dst=edge_dst_of(b["kind"], b))
        try:
            db.add(row)
            _apply(db, b, seq, ctx)           # a flush here can meet the seq clash too
            db.commit()
        except IntegrityError:
            db.rollback()
            if head(db)[0] == last:
                raise                         # the head did not move: not a race
            continue                          # another append took this seq; decide again
        logger.info("authority entry %d appended: %s by %s (%s)", seq, b["kind"],
                    actor.subject, why)
        _alert(db, b, seq, actor.subject, why, bootstrap=bool(bootstrap), ref=actor.ref)
        if actor.kind == "seed" and b.get("kind") == "grant":
            _alert_seed_grant(db, b, seq, actor.ref)
        receipt = {**_receipt(row, "appended"), "batch": batch}
        _settle_invite(db, b, ctx.claimed_from, actor.subject)
        return receipt
    raise EntryRefused("the ledger head moved three times; try again", 409)


def _settle_invite(db: Session, b: dict, claimed_from, person: str) -> None:
    """An invite's address and its record's read, settled once an entry on it commits, whatever
    path submitted it (`invite_settle`). The entry stands even when this fails."""
    from origin.services import invite_settle
    invite_id, claimed = invite_settle.invite_of(b, claimed_from)
    if invite_id is None:
        return
    try:
        invite_settle.settle(db, person, invite_id, claimed=claimed)
    except Exception:  # the entry is committed; a cleanup failure is logged, never raised
        db.rollback()
        logger.exception("invite %s not settled after its entry", invite_id)


# -- the bootstrap credential ----------------------------------------------------------------------

def _entry_ids(b: dict) -> list:
    if b["kind"] == "grant":
        return [b["grant_id"], b["resource_id"]]
    if b["kind"] in ("edge.add", "edge.remove"):
        return [b["src"], b["dst"]]
    if b["kind"] == "drop_key":
        return [b["collection_id"]]
    if b["kind"] == "job_grant":
        return [b["grant_id"], b["principal"]]
    return [b["principal_id"]]


def seen(db: Session, nid: str) -> bool:
    """Whether an ordinary entry brought `nid` into being here: a bootstrap does not state it."""
    node = db.get(AuthorityNode, nid)
    return node is not None and bool(node.created_by)


def _bootstrap_allowed(db: Session, b: dict, window_ids: Optional[list]) -> None:
    """A bootstrap entry states what Mantle held before the ledger, for ids no ordinary entry
    has touched. Once the ledger has ordinary entries, only the ids the operator listed when
    re-opening it are accepted.

    An edge into a member the ledger has not seen states only that member: its collection may
    be one the ledger holds. So a collection made before the ledger, under one made since, comes
    into the replica with its place, and takes edges after. No id the ledger holds comes within
    anyone's reach by this: the edge reaches only the unseen member. An edge into a seen member
    still states that member, and is refused."""
    stated = _entry_ids(b)
    if b["kind"] == "edge.add" and not seen(db, b["dst"]):
        stated = [b["dst"]]
    for nid in stated:
        if seen(db, nid):
            raise EntryRefused(f"{nid!r} is an id the ledger already holds; a bootstrap states "
                               f"only what it has not seen")
    grant = db.get(AuthorityGrant, b["grant_id"]) if b["kind"] == "grant" else None
    if grant is not None and grant.created_by:
        raise EntryRefused("a grant the ledger already holds is not restated by a bootstrap")
    if b["kind"] in ("edge.add", "edge.remove"):
        edge = db.get(AuthorityEdge, (b["src"], b["dst"]))
        if edge is not None and edge.added_by:
            raise EntryRefused("an edge the ledger already holds is not restated by a bootstrap")
    listed = set(window_ids or ())
    if listed and not set(stated) <= listed:
        raise EntryRefused("a bootstrap window that lists ids states those ids only")
    ordinary = db.query(AuthorityEntry).filter(AuthorityEntry.bootstrap.is_(False)).first()
    if ordinary is not None:
        if not listed:
            raise EntryRefused("the ledger has ordinary entries; a bootstrap is accepted only "
                               "for the ids the operator listed when re-opening it")

def _aware(t):
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def issue_bootstrap_credential(db: Session, operator_id: str, minutes: int = 60,
                               ids: Optional[list] = None) -> dict:
    """A credential for bootstrap entries and nothing else: `scope=authority.bootstrap`,
    `aud=origin`, an hour at most, recorded by `jti`, withdrawn by `close_bootstrap`.
    `verify_share_credential` refuses it as an acting credential."""
    import secrets

    from origin.services.auth_service import issue_system_delegation_token

    minutes = max(1, min(int(minutes), MAX_BOOTSTRAP_MINUTES))
    jti = secrets.token_hex(16)
    expires = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    token = issue_system_delegation_token(operator_id, actor=operator_id, scope=BOOTSTRAP_SCOPE,
                                          audience="origin", ttl_seconds=minutes * 60, jti=jti,
                                          max_ttl_seconds=MAX_BOOTSTRAP_MINUTES * 60)
    _drop_spent_lists(db)
    db.add(AuthorityBootstrapWindow(id=jti, opened_by=operator_id, expires_at=expires,
                                    ids=json.dumps(sorted(set(ids))) if ids else None))
    db.commit()
    return {"token": token, "id": jti, "expires_at": expires.isoformat(timespec="seconds")}


def verify_bootstrap_credential(db: Session, token: str, operator_id: Optional[str]) -> str:
    """The operator id the bootstrap credential speaks for, or `EntryRefused`. See
    `bootstrap_window` for the ids it is good for."""
    from origin import config
    from origin.services.auth_verifier import verify_token

    payload = verify_token(token or "") or {}
    if (payload.get("iss") != config.AUTHORITY_ISSUER or payload.get("scope") != BOOTSTRAP_SCOPE
            or payload.get("aud") != "origin"):
        raise EntryRefused("a bootstrap entry needs the operator's bootstrap credential")
    row = db.get(AuthorityBootstrapWindow, str(payload.get("jti") or ""))
    if row is None or row.closed_at is not None or _aware(row.expires_at) <= datetime.now(
            timezone.utc):
        raise EntryRefused("the bootstrap credential is withdrawn or expired")
    if not operator_id or payload.get("sub") != str(operator_id) or row.opened_by != str(
            operator_id):
        raise EntryRefused("the bootstrap credential is not the current operator's")
    return str(operator_id)


def bootstrap_window(db: Session, token: str) -> AuthorityBootstrapWindow:
    from jose import jwt as jose_jwt
    return db.get(AuthorityBootstrapWindow, str(jose_jwt.get_unverified_claims(token).get("jti")))


def _drop_spent_lists(db: Session) -> None:
    """A window that is closed or expired keeps no id list: `verify_bootstrap_credential` refuses
    its credential before any reader looks at the list, and a seed's list runs to megabytes."""
    now = datetime.now(timezone.utc)
    for w in (db.query(AuthorityBootstrapWindow)
              .filter(AuthorityBootstrapWindow.ids.isnot(None)).all()):
        if w.closed_at is not None or _aware(w.expires_at) <= now:
            w.ids = None


def finish_bootstrap(db: Session, token: str) -> None:
    """The batch the credential was issued for is done: it is good for nothing more."""
    w = bootstrap_window(db, token)
    if w is not None and w.closed_at is None:
        w.closed_at = datetime.now(timezone.utc)
    _drop_spent_lists(db)
    db.commit()


def close_bootstrap(db: Session) -> int:
    rows = (db.query(AuthorityBootstrapWindow)
            .filter(AuthorityBootstrapWindow.closed_at.is_(None)).all())
    for r in rows:
        r.closed_at = datetime.now(timezone.utc)
    _drop_spent_lists(db)
    db.commit()
    return len(rows)


# -- verification ----------------------------------------------------------------------------------

def _signing_keys(db: Session) -> Dict[str, str]:
    keys = {r.kid: r.public_pem for r in db.query(AuthoritySigningKey)}
    try:
        from origin.key_manager import get_public_key_pem
        keys.setdefault(current_kid(), get_public_key_pem())
    except Exception:  # noqa: BLE001 — no key loaded: only recorded keys verify
        pass
    return keys


def _replay_charge(rep: MemoryReplica, src: str, seq: int) -> None:
    root = Reach(rep).root_of(src)
    if root in rep.nodes:
        rep.nodes[root] = {**rep.nodes[root], "part_removed_seq": seq, "part_removed": True}


def replay(db: Session) -> MemoryReplica:
    """The replica the ledger alone produces, applied entry by entry."""
    rep = MemoryReplica()
    made: Dict[str, int] = {}                # node -> the entry that made it, for a withdrawal
    for row in db.query(AuthorityEntry).order_by(AuthorityEntry.seq):
        b = json.loads(row.body)
        creator = "" if row.bootstrap else row.actor
        if b["kind"] == "grant":
            prior = rep.grants.get(b["grant_id"])
            g = _grant_from_body(b, prior.created_by if prior else creator)
            g = Grant(**{**g.__dict__, "claimed_from": (prior.claimed_from if prior
                                                         else row.claimed_from)})
            rep.grants[b["grant_id"]] = g
            if row.bootstrap:
                rep.nodes.setdefault(b["resource_id"], {"created_by": "", "member": False})
        elif b["kind"] == "edge.add":
            prior = rep.edges.get((b["src"], b["dst"]))
            if prior is not None and prior.get("origin") and not b["origin"] \
                    and row.compensates is None:
                _replay_charge(rep, b["src"], row.seq)      # a past demotion, as `_apply` does
            rep.edges[(b["src"], b["dst"])] = {
                "origin": b["origin"], "propagate": b["propagate"],
                "added_by": prior["added_by"] if prior else creator}
            if b["dst"] not in rep.nodes and (row.bootstrap or b["origin"]):
                made[b["dst"]] = row.seq                    # this entry makes it, as `_node` does
            if row.bootstrap:
                rep.nodes.setdefault(b["src"], {"created_by": "", "member": False})
                rep.nodes.setdefault(b["dst"], {"created_by": "", "member": False})
            elif b["origin"]:
                rep.nodes.setdefault(b["dst"], {"created_by": creator, "member": False})
            if b["origin"]:
                rep.nodes[b["dst"]]["member"] = True
        elif b["kind"] == "edge.remove":
            gone = rep.edges.pop((b["src"], b["dst"]), None)
            if gone is not None and gone.get("origin") and row.compensates is None:
                _replay_charge(rep, b["src"], row.seq)      # charged, as `_apply` charges it
            if gone is not None and gone.get("origin") and row.compensates is not None \
                    and b["dst"] in rep.nodes:              # a withdrawn creation, as `_unmake`
                if made.get(b["dst"]) == int(row.compensates):
                    del rep.nodes[b["dst"]]
                    made.pop(b["dst"], None)
                else:
                    rep.nodes[b["dst"]]["member"] = False
        elif b["kind"] == "root.confirm_empty":
            if b["principal_id"] in rep.nodes:
                rep.nodes[b["principal_id"]] = {**rep.nodes[b["principal_id"]],
                                                "confirmed_empty_seq": row.seq}
        elif b["kind"] in ("drop_key", "job_grant", "link"):
            continue                         # no reach: the replica holds them beside it
        elif b["kind"] == "root.retire":
            rep.roots.pop(b["principal_id"], None)
            rep.nodes.pop(b["principal_id"], None)
        else:
            rep.nodes.setdefault(b["principal_id"], {"created_by": creator, "member": False})
            rep.roots[b["principal_id"]] = {"root_id": b["root_id"], "registered_by": creator}
    return rep


def _tables(db: Session) -> MemoryReplica:
    rep = MemoryReplica()
    for r in db.query(AuthorityGrant):
        rep.grants[r.grant_id] = _grant_of(r)
    for r in db.query(AuthorityEdge):
        rep.edges[(r.src, r.dst)] = {"origin": bool(r.origin),
                                     "propagate": _prop_load(r.propagate), "added_by": r.added_by}
    for r in db.query(AuthorityNode):
        rep.nodes[r.node_id] = _node_view(r.created_by, r.member, r.part_removed_seq,
                                          r.confirmed_empty_seq)
    for r in db.query(AuthorityRoot):
        rep.roots[r.principal_id] = {"root_id": r.root_id, "registered_by": r.registered_by}
    return rep


def verify_chain(db: Session) -> Tuple[bool, str]:
    """Walk the whole ledger: every hash recomputed from its body (kid and credential kind
    included), every link to the one before, every co-signature against the key that made it
    (every key that has co-signed is kept, so rotation does not break this), and the replay of the
    whole chain compared with the replica tables. `(True, "<n> entries")` or `(False, <the first
    fault>)`."""
    keys = _signing_keys(db)
    prev, n = GENESIS, 0
    for row in db.query(AuthorityEntry).order_by(AuthorityEntry.seq):
        n += 1
        if row.seq != n:
            return False, f"a gap before entry {row.seq}"
        if row.prev_hash != prev:
            return False, f"entry {row.seq} does not link to the one before"
        body = json.loads(row.body)
        if canonical(normalise(body, canonical_times=False)) != row.body:
            return False, f"entry {row.seq} is not in canonical form"
        digest = entry_hash(seq=row.seq, prev_hash=row.prev_hash, body=body, actor=row.actor,
                            credential_kind=row.credential_kind,
                            credential_ref=row.credential_ref, bootstrap=bool(row.bootstrap),
                            compensates=row.compensates, kid=row.kid,
                            claimed_from=row.claimed_from)
        if digest != row.entry_hash:
            return False, f"entry {row.seq} does not hash to its recorded hash"
        pem = keys.get(row.kid)
        if pem is None or not verify_cosignature(digest, row.signature, pem):
            return False, f"entry {row.seq} carries a co-signature no recorded key made"
        prev = row.entry_hash
    replayed, held = replay(db), _tables(db)
    for name in ("grants", "edges", "roots", "nodes"):
        a, b = getattr(replayed, name), getattr(held, name)
        if name == "grants":
            a = {k: _structure(v) + (v.created_by, v.claimed_from) for k, v in a.items()}
            b = {k: _structure(v) + (v.created_by, v.claimed_from) for k, v in b.items()}
        if a != b:
            diff = sorted(set(a) ^ set(b)) or sorted(k for k in a if a[k] != b.get(k))
            return False, f"the replica's {name} differ from the ledger's replay at {diff[:3]}"
    return True, f"{n} entries"
