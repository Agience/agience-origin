"""
origin/config.py — Platform configuration.

Origin is the identity authority and owns the platform settings. Peers ask Origin for them over
HTTP; each service still reads its own service URIs from its own environment.

Runtime settings live in Origin's `platform_settings` table and are loaded into module-level
variables at boot. An operator may override a value through the environment, which always wins.

Read values as ``config.X`` in a function body, never ``from origin.config import X``: the
latter snapshots the value at import time and misses the Phase 2 rebinding below.

Boot phases, in the order they run:
  Phase 0                 — load_env(): reads `.env` into os.environ, before any os.getenv call.
  Phase 1  (import time)  — static constants, and safe defaults for every variable.
  Phase 2                 — `main._apply_db_settings_to_config()` rebinds the subset Origin
                            consumes from the platform-settings cache, environment first.
"""

import logging
import os
import uuid as _uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse as _urlparse, urlunparse as _urlunparse

from dotenv import load_dotenv as _load_dotenv


def _origin_only(uri: str) -> str:
    """Return scheme+host+port (strip path, query, fragment)."""
    p = _urlparse(uri)
    return _urlunparse((p.scheme, p.netloc, "", "", "", ""))

# ---------------------------------------------------------------------------
#  Phase 0: Load .env into os.environ (before any os.getenv calls)
# ---------------------------------------------------------------------------

_BACKEND_ROOT = Path(__file__).resolve().parent.parent


def load_env(base_dir: Optional[Path] = None) -> Optional[Path]:
    """Load a service's `.env` — called explicitly by each service at startup, never at import.

    Config is a module several services import; auto-loading a `.env` relative to this file (origin)
    would inject origin's `.env` into every importer's process and clobber the environment a service
    (or a test) has already set. So each service calls this once from its own `main.py` with its own
    `base_dir`, and a `.env` only ever provides defaults: the process environment always wins
    (`override=False`, standard 12-factor). A supervisor that sets the environment directly and
    ships no `.env` makes this a no-op.
    """
    # Tests set AGIENCE_NO_DOTENV=1 so a real dev `.env` on the machine can never leak into a test's
    # environment (`load_dotenv` mutates os.environ outside monkeypatch's restore, so it would persist).
    if os.getenv("AGIENCE_NO_DOTENV"):
        return None
    root = Path(base_dir).resolve() if base_dir else _BACKEND_ROOT
    for candidate in (root / ".env", root.parent / ".env"):
        if candidate.is_file():
            _load_dotenv(candidate, override=False)
            return candidate
    return None

# ---------------------------------------------------------------------------
#  Phase 1: Static constants (safe at import time, never change)
# ---------------------------------------------------------------------------

# In a checkout this package lives at <repo>/src/origin/, so the repo root is one level above
# _BACKEND_ROOT. Installed into a virtualenv it sits in site-packages, where the on-disk layout
# reveals nothing about where the deployment keeps its data — so AGIENCE_BASE_DIR pins the root
# explicitly and a managed install sets it.
_BASE_DIR_OVERRIDE = os.getenv("AGIENCE_BASE_DIR")
BASE_DIR = (
    Path(_BASE_DIR_OVERRIDE).resolve()
    if _BASE_DIR_OVERRIDE
    else (_BACKEND_ROOT.parent if _BACKEND_ROOT.name == "src" else _BACKEND_ROOT)
)
KEYS_DIR = Path(os.getenv("KEYS_DIR", str(BASE_DIR / ".data" / "keys")))

# Platform identity — deterministic UUID, never changes.
AGIENCE_PLATFORM_USER_ID = str(_uuid.uuid5(_uuid.NAMESPACE_URL, "agience://platform"))


# ---------------------------------------------------------------------------
#  Phase 1: DB-backed variables — initialized to safe defaults.
#  These are rebound in Phase 2 after settings are loaded from origin's database.
# ---------------------------------------------------------------------------

# Email verification — require new password sign-ups to confirm their email via
# a link before they can sign in. Disabled by default; enable with
# EMAIL_VERIFICATION_ENABLED=true. EMAIL_VERIFICATION_ALLOWLIST (comma-separated
# emails and/or bare domains) is auto-verified (skips the email). Both can also
# be set as platform settings (auth.email_verification.*) which win at runtime.
EMAIL_VERIFICATION_ENABLED: bool = os.getenv(
    "EMAIL_VERIFICATION_ENABLED", ""
).strip().lower() in ("1", "true", "yes", "on")
EMAIL_VERIFICATION_ALLOWLIST: list = [
    e.strip().lower()
    for e in os.getenv("EMAIL_VERIFICATION_ALLOWLIST", "").split(",")
    if e.strip()
]
# OAuth providers (all optional, configured via settings UI)
GOOGLE_OAUTH_CLIENT_ID: Optional[str] = None
GOOGLE_OAUTH_CLIENT_SECRET: Optional[str] = None
GOOGLE_OAUTH_REDIRECT_URI: Optional[str] = None

MICROSOFT_ENTRA_TENANT: str = "common"
MICROSOFT_ENTRA_CLIENT_ID: Optional[str] = None
MICROSOFT_ENTRA_CLIENT_SECRET: Optional[str] = None
MICROSOFT_ENTRA_REDIRECT_URI: Optional[str] = None

AUTH0_DOMAIN: Optional[str] = None
AUTH0_CLIENT_ID: Optional[str] = None
AUTH0_CLIENT_SECRET: Optional[str] = None
AUTH0_REDIRECT_URI: Optional[str] = None

CUSTOM_OIDC_NAME: Optional[str] = None
CUSTOM_OIDC_METADATA_URL: Optional[str] = None
CUSTOM_OIDC_CLIENT_ID: Optional[str] = None
CUSTOM_OIDC_CLIENT_SECRET: Optional[str] = None
CUSTOM_OIDC_REDIRECT_URI: Optional[str] = None
CUSTOM_OIDC_SCOPES: str = "openid email profile"

# One identity provider by its kind, read through `prism.trust.identity.provider_for`: the kind
# names a prism adapter, which turns its org and authorization server (or an explicit issuer) into
# the issuer and its discovery document. The provider registers under its kind's name.
IDP_PROVIDER: Optional[str] = None
IDP_LABEL: Optional[str] = None
IDP_ORG: Optional[str] = None
IDP_AUTHORIZATION_SERVER: Optional[str] = None
IDP_ISSUER: Optional[str] = None
IDP_CLIENT_ID: Optional[str] = None
IDP_CLIENT_SECRET: Optional[str] = None
IDP_REDIRECT_URI: Optional[str] = None
# What the provider offers beyond sign-in, by the open standard each stands for, comma-separated
# (`shared_signals`, `token_exchange`; prism's `Capability`), added to its kind's own.
IDP_CAPABILITIES: Optional[str] = None
# The service client Origin keeps the provider's agent directory with, and the PEM private key it
# signs its client assertion with (`services.agent_directory.from_config`).
IDP_DIRECTORY_CLIENT_ID: Optional[str] = None
IDP_DIRECTORY_KEY: Optional[str] = None

# Who signs people in: `origin` (Origin's own sign-in), `oidc` (the custom OIDC provider) or a
# registered provider's name (the `auth.idp` kind, `entra`, `google`, `auth0`). Any value but
# `origin` turns Origin's own sign-in off (`services.identity_mode`).
IDENTITY_PROVIDER: str = "origin"

# Password auth. `auth.password.enabled` and `auth.password.min_length` are platform settings and
# are read straight from the settings cache at each call site, so they have no module variable here.
#
# OWASP's current PBKDF2-HMAC-SHA256 floor for password storage. Raising it is safe for stored
# hashes because `auth_service.hash_password` writes the count into the hash and `verify_password`
# reads it back per hash — an account created at 200000 keeps verifying, and
# `auth_router._upgrade_password_hash_if_stale` re-derives it at this cost on its owner's next
# successful sign-in. Read from the environment here or nowhere.
PASSWORD_PBKDF2_ITERS: int = int(os.getenv("PASSWORD_PBKDF2_ITERS") or 600000)

# URIs & identity.
#   FACET_URI   — where users reach the front end
#   ORIGIN_URI  — this service: identity, OIDC issuer, JWT `iss`
FACET_URI: str = os.getenv("FACET_URI", "http://localhost:8080")
# `FACET_URIS` lists every facet base this authority serves, not just the one in `FACET_URI`
# (CORS, links). It decides no redirect: where a code may go is `CLIENT_REDIRECT_URIS`, exactly.
FACET_URIS: list = [
    u.strip() for u in os.getenv("FACET_URIS", "").split(",") if u.strip()
]
ORIGIN_URI: str = os.getenv("ORIGIN_URI", "http://localhost:8080")
# Mantle's own address. Mantle serves pages under it, so no redirect URI on its origin is ever
# admitted, whatever a list names (`auth_service.is_client_redirect_allowed`).
MANTLE_URI: str = os.getenv("MANTLE_URI", "")


def without_mantle(values) -> list:
    """`values` (a list, or one comma-separated string) with every address on Mantle's host
    dropped: Mantle serves pages, so it is never an allowed origin, an SSO return or the app."""
    from urllib.parse import urlparse

    if isinstance(values, str):
        values = [u.strip() for u in values.split(",") if u.strip()]
    mantle = (urlparse(MANTLE_URI).hostname or "").lower() if MANTLE_URI else ""
    out = []
    for v in values or []:
        try:
            host = (urlparse(str(v)).hostname or "").lower()
        except ValueError:
            host = ""
        if not mantle or host != mantle:
            out.append(v)
    return out


def _redirect_map_from_env() -> dict:
    """`CLIENT_REDIRECT_URIS`: a JSON object, first-party client id → list of exact redirect URIs.

    Unset is an empty map, and an empty map admits no first-party redirect at all. A value that is
    not such an object stops the process at import, naming the setting: a sign-in that silently
    admits nothing would be read as an outage rather than a typo."""
    import json

    raw = os.getenv("CLIENT_REDIRECT_URIS", "").strip()
    if not raw:
        return {}
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"CLIENT_REDIRECT_URIS is not JSON: {exc}") from None
    if not isinstance(doc, dict) or not all(
            isinstance(k, str) and isinstance(v, list) and all(isinstance(u, str) for u in v)
            for k, v in doc.items()):
        raise RuntimeError('CLIENT_REDIRECT_URIS must be a JSON object of client id → list of '
                           'URIs, e.g. {"platform": ["https://app.example/auth/callback"]}')
    # Kept as written: a URI on Mantle's origin is refused at each check (`auth_service._on_mantle`,
    # scheme, host and port), so another port on Mantle's host, such as Origin's own on a
    # single-host install, stays listed.
    return {k: [u.strip() for u in v if u.strip()] for k, v in doc.items()}


#: The exact redirect URIs each first-party client (`PLATFORM_CLIENT_ID`, `PLATFORM_CLIENT_IDS`)
#: may receive a code at, compared whole (`auth_service.is_client_redirect_allowed`). No redirect
#: target exists in code: a node, a local install included, lists its own.
CLIENT_REDIRECT_URIS: dict = _redirect_map_from_env()
#: The exact redirect URIs a dynamic registration (`POST /auth/register`) may name. Empty refuses
#: every one. A loopback entry admits any port, as RFC 8252 §7.3 requires; nothing else varies.
CLIENT_REGISTRATION_REDIRECT_URIS: list = [
    u.strip() for u in os.getenv("CLIENT_REGISTRATION_REDIRECT_URIS", "").split(",") if u.strip()]
#: New accounts paused (review 11, M8): Origin itself refuses every registration route, whatever
#: sits in front of it. Also the platform setting `auth.registration.paused`.
REGISTRATION_PAUSED: bool = os.getenv("REGISTRATION_PAUSED", "").strip().lower() in (
    "1", "true", "yes")


def forwarded_trust_problem() -> "str | None":
    """Why uvicorn's forwarded-header trust is unsafe, or None (review 11, M8). Origin takes the
    client address uvicorn derives, and uvicorn takes `X-Forwarded-For` only from the peers in
    `FORWARDED_ALLOW_IPS`. On loopback TCP every local service is 127.0.0.1, so trust there cannot
    name Caddy alone; served on a unix socket that only Caddy's group may open (`ORIGIN_UDS`,
    rendered as uvicorn's `--uds`), every connection is Caddy's, and `*` is exactly that. `*` on
    TCP trusts every peer and is refused."""
    raw = os.getenv("FORWARDED_ALLOW_IPS", "").strip()
    if not raw:
        return None                       # uvicorn's own default: 127.0.0.1
    if any(p.strip() == "*" for p in raw.split(",")) and not os.getenv("ORIGIN_UDS", "").strip():
        return ("FORWARDED_ALLOW_IPS='*' on TCP trusts every peer's X-Forwarded-For: serve Origin "
                "on a unix socket only Caddy may open (ORIGIN_UDS), or name Caddy alone")
    return None


#: The persona servers that receive a caller only as a narrowed delegation (review 11, H3): each its
#: own audience and scope `persona:<name>`.
#: Every persona Chorus hosts, and Crystal: each a narrow audience the app may call directly
#: (aria, astra, ophan and seraph too).
PERSONA_AUDIENCES = ("aria", "astra", "iris", "lumen", "ophan", "sage", "seraph", "crystal")
#: Scopes no narrowed delegation ever carries: `platform:admin`, and Ember's share, which is gone
#: (sharing happens only in the person's own session).
NEVER_NARROWED = frozenset({"platform:admin", "ember:share"})
#: Set when `NARROW_AUDIENCES` does not parse as `{audience: scopes}`: then no narrowed audience
#: exists at all (`auth_service.narrow_audiences`).
NARROW_AUDIENCES_MALFORMED = False


def _default_narrow_audiences() -> dict:
    # `relay`: the desktop relay a person connects in their session (review 23), never their
    # platform token.
    # `mantle`: a native client's sign-in narrowed to Mantle's home routes (`NARROW_CLIENTS`).
    out = {"ember": ["ember:memory", "ember:read"], "relay": ["relay:host"], "mantle": ["mantle:home"]}
    for p in PERSONA_AUDIENCES:
        out[p] = [f"persona:{p}"]
    return out


def _narrow_audiences_from_env() -> dict:
    """`NARROW_AUDIENCES` as `{audience: [scopes]}`. Unset: Ember and the persona servers. Set but
    malformed (not JSON, not an object, a value that is not a string or list of strings): nothing,
    and `NARROW_AUDIENCES_MALFORMED` says so, which closes every narrowed audience."""
    import json as _json
    global NARROW_AUDIENCES_MALFORMED
    NARROW_AUDIENCES_MALFORMED = False
    raw = os.getenv("NARROW_AUDIENCES", "").strip()
    if not raw:
        return _default_narrow_audiences()
    try:
        parsed = _json.loads(raw)
    except ValueError:
        parsed = None
    out = {}
    if isinstance(parsed, dict):
        for aud, scopes in parsed.items():
            if isinstance(scopes, str):
                scopes = scopes.split()
            if not isinstance(scopes, list) or not all(isinstance(x, str) for x in scopes):
                out = None
                break
            out[str(aud)] = [x for x in scopes if x and x not in NEVER_NARROWED]
    else:
        out = None
    if out is None:
        NARROW_AUDIENCES_MALFORMED = True
        logging.getLogger(__name__).error(
            "NARROW_AUDIENCES is malformed (%r): no narrowed audience is issued", raw[:80])
        return {}
    return out


#: The narrow audiences a person's access token may be exchanged for (RFC 8693, review 8 R3):
#: audience -> the scopes it may carry. JSON in `NARROW_AUDIENCES`; by default Ember alone. Every
#: `FACET_URIS` origin other than `APP_URI` and Origin's own is one too, with scope `persona`
#: (`auth_service.narrow_audiences`).
NARROW_AUDIENCES: dict = _narrow_audiences_from_env()
def _narrow_hops_from_env() -> dict:
    """`NARROW_HOPS` as `{from_audience: [to_audience, ...]}`: the pairs along which a persona may
    exchange its narrowed delegation for one narrowed to the next (review 12, decision 2). Unset:
    Crystal to each persona, and Lumen to Sage. Malformed: none at all, logged."""
    import json as _json
    raw = os.getenv("NARROW_HOPS", "").strip()
    if not raw:
        return {"crystal": [p for p in PERSONA_AUDIENCES if p != "crystal"], "lumen": ["sage"]}
    try:
        parsed = _json.loads(raw)
    except ValueError:
        parsed = None
    if (not isinstance(parsed, dict) or not all(
            isinstance(v, list) and all(isinstance(x, str) for x in v) for v in parsed.values())):
        logging.getLogger(__name__).error("NARROW_HOPS is malformed (%r): no hop is made",
                                          raw[:80])
        return {}
    return {str(k): [str(x) for x in v] for k, v in parsed.items()}


#: The cross-persona hops Origin makes (`/internal/narrow-hop`), and only these. A parent
#: artifact's exchange for its child goes along the grant the parent holds instead (FR-007).
NARROW_HOPS: dict = _narrow_hops_from_env()
#: A narrow audience that is no server of its own, and the persona server that hosts it: that
#: persona alone exchanges a delegation narrowed to it, for its own server delegation with the
#: same scope (Crystal writes the person's desktop relay artifact, `relay:host`).
NARROW_HOSTS: dict = {"relay": "crystal"}


def _id_jag_issuers_from_env() -> list:
    """`ID_JAG_ISSUERS` as a JSON list of identity provider blocks (`prism.trust.identity`), each
    with the admin's `allow` policy. Unset: none. Malformed: none, logged, so no assertion passes."""
    import json as _json
    raw = os.getenv("ID_JAG_ISSUERS", "").strip()
    if not raw:
        return []
    try:
        parsed = _json.loads(raw)
    except ValueError:
        parsed = None
    if not isinstance(parsed, list) or not all(isinstance(b, dict) for b in parsed):
        logging.getLogger(__name__).error("ID_JAG_ISSUERS is malformed (%r): no identity assertion "
                                          "is exchanged", raw[:80])
        return []
    return parsed


#: The identity providers whose identity assertions (ID-JAG) the token endpoint exchanges for
#: Origin's delegation, and for which clients and people (`services.id_jag`).
ID_JAG_ISSUERS: list = _id_jag_issuers_from_env()


def _narrow_facets_from_env() -> list:
    """`NARROW_FACETS`: the facet origins a first-party sign-in is narrowed to (review 12). A
    redirect URL never makes itself an audience: a facet is narrowed to only when listed here."""
    return [o.strip().rstrip("/").lower() for o in os.getenv("NARROW_FACETS", "").split(",")
            if o.strip()]


#: Facet origins a sign-in delivered there is narrowed to (`auth_service.narrow_audiences`).
NARROW_FACETS: list = _narrow_facets_from_env()
#: Set when `NARROW_CLIENTS` does not parse as `{client_id: audience}`: then no client is mapped.
NARROW_CLIENTS_MALFORMED = False


def _narrow_clients_from_env() -> dict:
    """`NARROW_CLIENTS` as `{client_id: audience}`: the first-party native clients whose sign-in
    is narrowed to that audience, whatever redirect it is delivered to (`auth_service.
    facet_narrowing`). Unset: none. Malformed: none, and `NARROW_CLIENTS_MALFORMED` says so."""
    import json as _json
    global NARROW_CLIENTS_MALFORMED
    NARROW_CLIENTS_MALFORMED = False
    raw = os.getenv("NARROW_CLIENTS", "").strip()
    if not raw:
        return {}
    try:
        parsed = _json.loads(raw)
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict) or not all(
            isinstance(k, str) and k and isinstance(v, str) and v for k, v in parsed.items()):
        NARROW_CLIENTS_MALFORMED = True
        logging.getLogger(__name__).error(
            "NARROW_CLIENTS is malformed (%r): no client sign-in is narrowed", raw[:80])
        return {}
    return dict(parsed)


#: The native clients whose sign-in is narrowed to one audience (`auth_service.client_audience`).
NARROW_CLIENTS: dict = _narrow_clients_from_env()
#: After this ISO time, a refresh token with no `jti` (issued before rotation) is refused.
REFRESH_LEGACY_CUTOFF: str = os.getenv("REFRESH_LEGACY_CUTOFF", "")
# `APP_URI` is where a signed-in person continues to from Origin's own pages — the account page's
# "Continue to Agience". Named on its own rather than picked out of `FACET_URI`/`FACET_URIS`: on a
# node that serves its sign-in pages from Origin, `FACET_URI` is Origin itself, and `FACET_URIS`
# lists every admitted facet in no order that says which one is the app. Unset means no link.
APP_URI: str = (without_mantle(os.getenv("APP_URI", "")) or [""])[0]
# `SSO_RETURN_URIS` lists the exact URLs (origin and path) the sign-in pages hand an existing
# session to without a click, beyond the app's root from `APP_URI`. Anything not listed gets the
# sign-in form. Comma-separated, https only.
SSO_RETURN_URIS: list = without_mantle(os.getenv("SSO_RETURN_URIS", ""))
# `SHARED_CLIENT_NETWORKS` lists client networks (CIDR, comma-separated) whose requests are known to
# be many people's — a front end that relays `/auth/*` to Origin server-side, for example. Two
# per-client limits skip them:
#   * the per-client mail cap on the unauthenticated mail endpoints (the per-address caps still
#     apply), logged once per window when it is skipped;
#   * the per-client cap on sign-ins in flight (`auth_service.KDF_IN_FLIGHT_PER_CLIENT`); the
#     overall shed on derivation-spending requests still applies.
# Each entry must name exactly what it covers (a host as `a.b.c.d/32`, a network by its base
# address): one with host bits set, or an IPv4-mapped IPv6 form, is refused with a WARNING naming
# it.
#
# THE TRADE-OFF. A relay that is not listed reaches Origin as one client, so every person behind it
# shares one client's limits: the mail cap and the in-flight cap then bind the whole relay. A relay
# that is listed exempts everyone routing through it from both per-client limits, a client abusing
# it included. Neither is right; listing a relay is the lesser harm when Origin cannot see through
# it.
#
# THE FIX IS FOR ORIGIN TO SEE REAL CLIENT ADDRESSES. Every per-client limit keys on the client
# address uvicorn reports. Run uvicorn with `FORWARDED_ALLOW_IPS` naming exactly the reverse proxy
# in front of it (default 127.0.0.1, a proxy on the same host), have that proxy set
# `X-Forwarded-For` from its own peer, and — where a relay sits in front of that proxy — have the
# proxy trust the relay (Caddy: `trusted_proxies` naming the relay) so the address it forwards is
# the person's, not the relay's. Never `FORWARDED_ALLOW_IPS=*`: that lets any caller name its own
# address. With that in place this list stays empty.
SHARED_CLIENT_NETWORKS: list = [
    u.strip() for u in os.getenv("SHARED_CLIENT_NETWORKS", "").split(",") if u.strip()
]
PLATFORM_CLIENT_ID: str = os.getenv("PLATFORM_CLIENT_ID", "agience-client")
# `PLATFORM_CLIENT_IDS` lists every first-party OAuth client this authority mints full user JWTs
# for, not just the one in `PLATFORM_CLIENT_ID`. Same shape as `FACET_URI`/`FACET_URIS`, for the
# same reason: `PLATFORM_CLIENT_ID` stays first and every existing node declares it, while a node
# in fact runs several first-party surfaces — mantle's browser sign-in reads its own
# `MANTLE_OIDC_CLIENT_ID`, which has no default and is under no obligation to equal this value.
#
# Membership is the whole of the first-party test: a client id is first-party because an operator
# enrolled it here and third-party otherwise. Every id absent from this set gets the scoped,
# PII-free `mcp_client` token — including one that enrolled itself through `POST /auth/register`,
# which writes `oauth_clients` and which no first-party check reads. A client vouching for itself
# is not an operator naming it.
#
# This is an admission list as well as a trust list, and Mantle's browser client needs it.
# `/authorize` refuses a `client_id` that is neither named here nor registered in `oauth_clients`,
# so an unenrolled `MANTLE_OIDC_CLIENT_ID` does not reach a login page at all. Unenrolled, the
# browser would receive an `mcp_client` token with no email, no name and no roles.
PLATFORM_CLIENT_IDS: list = [
    c.strip() for c in os.getenv("PLATFORM_CLIENT_IDS", "").split(",") if c.strip()
]
# RFC 7591 dynamic client registration — whether `POST /auth/register` exists at all, and whether
# it demands an initial access token when it does.
#
# Off is the default because open is the unsafe half. An enabled, tokenless endpoint lets any
# anonymous caller write rows to `oauth_clients` without bound; on a node reachable from the
# internet that is a spam surface, and on a home node it is the whole point — the same endpoint,
# two deployments, so the difference belongs in configuration rather than in a fork of the handler.
# A node that does nothing gets the behaviour it has today: no `registration_endpoint` in the
# discovery document and nothing to POST to.
#
# `CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN` is RFC 7591 §3's initial access token, presented as an
# RFC 6750 bearer token on the registration request. Set it and registration is gated; leave it
# empty and an enabled endpoint is open to anyone who can reach it.
#
# Read from the environment here or nowhere: `_apply_db_settings_to_config` names neither of
# these, so a platform-settings row by either name would never reach the running value.
CLIENT_REGISTRATION_ENABLED: bool = os.getenv(
    "CLIENT_REGISTRATION_ENABLED", ""
).strip().lower() in ("1", "true", "yes", "on")
CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN: str = os.getenv(
    "CLIENT_REGISTRATION_INITIAL_ACCESS_TOKEN", ""
).strip()
# Whether `GET /internal/persons/{id}` refuses a caller that presents no subject token.
#
# The platform-service check on that route proves the caller is one of the four named services and
# stops there: a service JWT carries `iss=sub=<service>` and no subject, so it says who is asking
# and never on whose behalf. `/internal/delegation-token` already shows the shape that closes
# that — the caller presents the subject's own token and Origin derives the subject from what it
# verified, never from a caller-asserted id. The person lookup takes the same credential in an
# `X-Subject-Token` header, and this setting decides whether its absence is refused.
#
# Off by default, because a live caller sends nothing. Chorus's platform-email path resolves a
# recipient's address while handling a Stripe webhook, where there is no user token in hand to
# forward, so turning this on before that path carries one takes receipt and usage-warning mail
# down.
#
# The flag governs the absence and nothing else. A presented `X-Subject-Token` is verified, refused
# if it is not a live user token, and required to name the person in the path — on both settings.
# So a caller that starts sending one is held to the tighter rule the moment it ships rather than at
# the flip, and no caller can weaken itself by sending one. Every call that still arrives without
# one is logged at WARNING naming the caller; when that log is quiet, the flip costs nothing.
#
# Read from the environment here or nowhere, exactly as the two settings above: `_SETTING_MAP` does
# not list it and `main.py::_apply_db_settings_to_config` does not name it, so a platform-settings
# row by this name would never reach the running value.
PERSON_LOOKUP_SUBJECT_TOKEN_REQUIRED: bool = os.getenv(
    "PERSON_LOOKUP_SUBJECT_TOKEN_REQUIRED", ""
).strip().lower() in ("1", "true", "yes", "on")
# JWT issuer/audience identity. This is the public origin URI and must be the same
# across every service (origin stamps it into `iss`; mantle/chorus validate against
# it). It is decoupled from ORIGIN_URI because mantle/chorus reach origin over the
# internal url (http://origin:8080) but must still trust the public issuer. Set
# AUTHORITY_ISSUER=https://<domain> on every service; falls back to ORIGIN_URI for
# single-host/dev where they coincide.
AUTHORITY_ISSUER: str = _origin_only(os.getenv("AUTHORITY_ISSUER") or ORIGIN_URI)

# The authority service a node may run beside Origin (agience-authority), by its base URL. When
# set, a person's sign-out everywhere sends it Origin's signed sign-out notice
# (`services.signout_notice`); empty, nothing is sent.
AUTHORITY_SERVICE_URI: str = os.getenv("AUTHORITY_SERVICE_URI", "").strip().rstrip("/")


def settle_issuer(stored_facet_uri: Optional[str] = None) -> str:
    """Set and return the issuer a running Origin signs and verifies with, once its platform
    settings are loaded: `AUTHORITY_ISSUER` from the environment, then `ORIGIN_URI` from the
    environment, then the stored `branding.facet_uri`, then the value read above. Mantle and Chorus
    read `AUTHORITY_ISSUER` first too, so every service names the same issuer.

    Origin's startup and every process that signs for it (the authority bootstrap script) call this,
    so a credential the script mints carries the `iss` the server checks.
    """
    global AUTHORITY_ISSUER
    AUTHORITY_ISSUER = _origin_only(
        os.getenv("AUTHORITY_ISSUER") or os.getenv("ORIGIN_URI") or stored_facet_uri
        or AUTHORITY_ISSUER or "http://localhost:8080")
    return AUTHORITY_ISSUER

# Authority domain = host of the public issuer (e.g. my.agience.ai), not the internal
# origin host. Derived from AUTHORITY_ISSUER so it's the public domain everywhere.
AUTHORITY_DOMAIN: str = _urlparse(AUTHORITY_ISSUER).hostname or "localhost"

# Event logger (optional)
EVENT_LOGGER_URI: Optional[str] = None
EVENT_LOGGER_USERNAME: Optional[str] = None
EVENT_LOGGER_PASSWORD: Optional[str] = None

# Email
PLATFORM_EMAIL_ADDRESS: str = ""

# Access control
ALLOWED_EMAILS: list[str] = []
ALLOWED_DOMAINS: list[str] = []
ALLOWED_GOOGLE_IDS: list[str] = []

# Key material is read through `origin.key_manager` at the point of use — `get_encryption_key()`,
# `get_nonce_secret()` — and is deliberately not mirrored into a module global here. A global would
# be a second copy that is correct only if something remembered to populate it.
# ---------------------------------------------------------------------------
#  Phase 2: the settings Origin rebinds from the platform-settings cache
# ---------------------------------------------------------------------------
#
# `main._apply_db_settings_to_config()` does the rebinding, and this map is what it reads to learn
# which environment variable outranks a stored value for a given setting key. The environment wins
# whenever it is set and non-empty; an empty assignment is treated as unset, so a stock `.env`
# template line does not blank a key correctly stored in the database.
#
# Only the OAuth provider keys are here, because they are the only ones resolved by that lookup.
# Everything else Origin rebinds — the facet bases, the sign-in allow-lists, email verification —
# is named explicitly in `_apply_db_settings_to_config`, and the settings whose only source is the
# environment are read where they are declared above.
#
#: setting key -> the environment variable that overrides it
_SETTING_MAP: dict[str, tuple[str]] = {
    # Google OAuth
    "auth.google.client_id": ("GOOGLE_OAUTH_CLIENT_ID",),
    "auth.google.client_secret": ("GOOGLE_OAUTH_CLIENT_SECRET",),
    "auth.google.redirect_uri": ("GOOGLE_OAUTH_REDIRECT_URI",),

    # Microsoft Entra
    "auth.microsoft.tenant": ("MICROSOFT_ENTRA_TENANT",),
    "auth.microsoft.client_id": ("MICROSOFT_ENTRA_CLIENT_ID",),
    "auth.microsoft.client_secret": ("MICROSOFT_ENTRA_CLIENT_SECRET",),
    "auth.microsoft.redirect_uri": ("MICROSOFT_ENTRA_REDIRECT_URI",),

    # Auth0
    "auth.auth0.domain": ("AUTH0_DOMAIN",),
    "auth.auth0.client_id": ("AUTH0_CLIENT_ID",),
    "auth.auth0.client_secret": ("AUTH0_CLIENT_SECRET",),
    "auth.auth0.redirect_uri": ("AUTH0_REDIRECT_URI",),

    # Custom OIDC
    "auth.oidc.name": ("CUSTOM_OIDC_NAME",),
    "auth.oidc.metadata_url": ("CUSTOM_OIDC_METADATA_URL",),
    "auth.oidc.client_id": ("CUSTOM_OIDC_CLIENT_ID",),
    "auth.oidc.client_secret": ("CUSTOM_OIDC_CLIENT_SECRET",),
    "auth.oidc.redirect_uri": ("CUSTOM_OIDC_REDIRECT_URI",),
    "auth.oidc.scopes": ("CUSTOM_OIDC_SCOPES",),

    # One identity provider, by its prism adapter kind
    "auth.idp.provider": ("IDP_PROVIDER",),
    "auth.idp.label": ("IDP_LABEL",),
    "auth.idp.org": ("IDP_ORG",),
    "auth.idp.authorization_server": ("IDP_AUTHORIZATION_SERVER",),
    "auth.idp.issuer": ("IDP_ISSUER",),
    "auth.idp.client_id": ("IDP_CLIENT_ID",),
    "auth.idp.client_secret": ("IDP_CLIENT_SECRET",),
    "auth.idp.redirect_uri": ("IDP_REDIRECT_URI",),
    "auth.idp.capabilities": ("IDP_CAPABILITIES",),
    "auth.idp.directory_client_id": ("IDP_DIRECTORY_CLIENT_ID",),
    "auth.idp.directory_key": ("IDP_DIRECTORY_KEY",),

    # Who signs people in
    "auth.identity_provider": ("IDENTITY_PROVIDER",),
}
