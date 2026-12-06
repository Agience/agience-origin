"""Tests for `POST /auth/bootstrap/claim` — first-operator bootstrap.

Covers:
  - Happy path: valid token creates person + can_admin grant + sets setup_complete
  - Idempotency: second call after success returns 410
  - Wrong token: 401
  - Token already cleared in manifest: 410
  - Manifest absent: 503
  - Password too short: 422
  - Email collision: 409
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient


def _seed_authority_manifest(keys_dir: Path, *, token: str = "the-secret-token") -> dict:
    """Write a minimal authority.manifest.json to KEYS_DIR. Returns the manifest dict."""
    manifest = {
        "artifact_id": "11111111-2222-3333-4444-555555555555",
        "content_type": "application/vnd.agience.authority+json",
        "schema_version": 1,
        "issuer": "https://platform.test",
        "trust_anchors": {},
        "bootstrap_token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
    }
    (keys_dir / "authority.manifest.json").write_text(json.dumps(manifest, indent=2))
    # Also drop a mantle/origin/chorus key for service_identity tests in this conftest.
    for name in ("origin", "mantle", "chorus"):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        from cryptography.hazmat.primitives import serialization
        (keys_dir / f"{name}.private.pem").write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    return manifest


@pytest.fixture
def with_authority(jwt_keypair):
    """Make `origin.authority_trust` see a fresh in-memory manifest, and restore the shared key
    directory afterward.

    `jwt_keypair` is session-scoped, so `_seed_authority_manifest` writes `authority.manifest.json`
    into a directory every later test shares, and that manifest declares `"trust_anchors": {}`.
    Resetting only the in-memory cache on teardown would leave the file behind, so every test that
    runs afterward and verifies a token through `origin.authority_trust` would find a manifest that
    trusts nobody.

    `_seed_authority_manifest` also regenerates `origin/mantle/chorus.private.pem` in that same
    shared directory, overwriting the session signing key that later tokens are minted against.
    This fixture snapshots and restores every file it touches, leaving the directory as it found
    it.
    """
    from origin import authority_trust

    touched = [jwt_keypair / "authority.manifest.json"] + [
        jwt_keypair / f"{n}.private.pem" for n in ("origin", "mantle", "chorus")
    ]
    snapshot = {p: (p.read_bytes() if p.exists() else None) for p in touched}

    authority_trust.reset_authority_manifest_for_tests()
    try:
        yield _seed_authority_manifest(jwt_keypair, token="the-secret-token")
    finally:
        for p, prev in snapshot.items():
            if prev is None:
                if p.exists():
                    p.unlink()
            else:
                p.write_bytes(prev)
        authority_trust.reset_authority_manifest_for_tests()


@pytest.fixture(autouse=True)
def _ensure_db_tables(client):
    """ORIGIN_SKIP_MIGRATIONS is set in conftest, so the tables do not exist
    in the in-memory SQLite. Create them via SQLAlchemy metadata for these tests.
    Depends on `client` so the app's lifespan has run and `init_engine()` has
    been called. Also clears the in-memory platform_settings cache between
    tests (module-level singleton would otherwise leak setup_complete=true).
    """
    # Importing models registers them on Base.metadata.
    from origin import models  # noqa: F401  (side-effect: registers models)
    from origin.db.base import Base
    from origin.db.session import get_engine
    from origin.services.platform_settings_service import settings as _settings

    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    _settings._values.clear()
    _settings._secrets.clear()
    yield
    _settings._values.clear()
    _settings._secrets.clear()
    Base.metadata.drop_all(bind=engine)


def test_claim_happy_path(client: TestClient, origin_app, with_authority):
    """Valid token creates the operator + grant + flips setup_complete."""
    resp = client.post(
        "/auth/bootstrap/claim",
        json={
            "token": "the-secret-token",
            "email": "operator@example.com",
            "name": "Op",
            "password": "averylongpassword",
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]
    assert body["refresh_token"]
    operator_id = body["person_id"]
    assert operator_id

    # Person row exists
    from origin.db.session import SessionLocal
    from origin.services import person_service
    from origin.services.platform_settings_service import settings as platform_settings

    with SessionLocal() as db:
        platform_settings.load_all(db)
        person = person_service.get_user_by_id(db, operator_id)
        assert person is not None
        assert person.email == "operator@example.com"
        assert person.name == "Op"

        # The operator's authority is recorded by platform.operator_id (the root
        # signal Origin + Mantle honor). No Origin grant is created — data-plane
        # authorization lives in the peer that owns the store.
        assert (platform_settings.get("platform.setup_complete") or "").lower() == "true"
        assert platform_settings.get("platform.operator_id") == operator_id


def test_claim_tokens_state_whether_the_operators_address_is_verified(
    client: TestClient, origin_app, with_authority
):
    """Mantle matches invites only on a token's `email_verified`, so the operator's first tokens
    carry it, equal to the stored fact."""
    import base64

    resp = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token", "email": "operator@example.com",
              "password": "averylongpassword"},
    )
    assert resp.status_code == 200, resp.text

    from origin.db.session import SessionLocal
    from origin.services import person_service

    with SessionLocal() as db:
        stored = bool(person_service.get_user_by_id(db, resp.json()["person_id"]).email_verified)
    for kind in ("access_token", "refresh_token"):
        payload = resp.json()[kind].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        assert claims.get("email_verified") is stored, kind


def test_claim_rejects_wrong_token(client: TestClient, origin_app, with_authority):
    resp = client.post(
        "/auth/bootstrap/claim",
        json={"token": "definitely-not-the-real-token"},
    )
    assert resp.status_code == 401
    assert "Invalid bootstrap token" in resp.json()["detail"]


def test_claim_idempotent_410(client: TestClient, origin_app, with_authority):
    """A successful claim flips setup_complete; second attempt returns 410."""
    r1 = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token"},
    )
    assert r1.status_code == 200, r1.text

    r2 = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token"},
    )
    assert r2.status_code == 410
    assert "already completed" in r2.json()["detail"].lower()


def test_claim_410_when_manifest_hash_cleared(client: TestClient, origin_app, jwt_keypair):
    """Manifest with bootstrap_token_hash=null returns 410 before token check."""
    from origin import authority_trust
    authority_trust.reset_authority_manifest_for_tests()
    manifest = {
        "artifact_id": "11111111-2222-3333-4444-555555555555",
        "content_type": "application/vnd.agience.authority+json",
        "schema_version": 1,
        "issuer": "https://platform.test",
        "trust_anchors": {},
        "bootstrap_token_hash": None,
    }
    (jwt_keypair / "authority.manifest.json").write_text(json.dumps(manifest))
    try:
        resp = client.post(
            "/auth/bootstrap/claim",
            json={"token": "anything"},
        )
        assert resp.status_code == 410
        assert "already consumed" in resp.json()["detail"].lower()
    finally:
        authority_trust.reset_authority_manifest_for_tests()


def test_claim_503_when_manifest_missing(client: TestClient, origin_app, jwt_keypair):
    """No manifest at all → 503 (operator must re-run init)."""
    from origin import authority_trust
    authority_trust.reset_authority_manifest_for_tests()

    manifest_path = jwt_keypair / "authority.manifest.json"
    saved = manifest_path.read_bytes() if manifest_path.exists() else None
    if manifest_path.exists():
        manifest_path.unlink()
    try:
        resp = client.post(
            "/auth/bootstrap/claim",
            json={"token": "x"},
        )
        assert resp.status_code == 503
        assert "manifest not found" in resp.json()["detail"].lower()
    finally:
        if saved is not None:
            manifest_path.write_bytes(saved)
        authority_trust.reset_authority_manifest_for_tests()


def test_claim_password_too_short_422(client: TestClient, origin_app, with_authority):
    resp = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token", "password": "short"},
    )
    assert resp.status_code == 422
    assert "12 characters" in resp.json()["detail"]


def test_claim_passwordless_operator_succeeds(client: TestClient, origin_app, with_authority):
    """Operator may skip password — they'll add one later via OAuth/passkey/reset."""
    resp = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token", "email": "op@example.com"},
    )
    assert resp.status_code == 200, resp.text

    from origin.db.session import SessionLocal
    from origin.services import person_service

    with SessionLocal() as db:
        person = person_service.get_user_by_email(db, "op@example.com")
        assert person is not None
        assert person.password_hash is None


def test_claim_email_collision_409(client: TestClient, origin_app, with_authority):
    """Pre-existing person with that email → 409. (Setup hasn't been claimed yet
    at this point — we manually seed a person to simulate the collision.)"""
    from origin.db.session import SessionLocal
    from origin.db import persons as db_persons

    with SessionLocal() as db:
        db_persons.create(
            db,
            {"email": "taken@example.com", "name": "Pre-existing", "username": "pre"},
        )
        db.commit()

    resp = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token", "email": "taken@example.com"},
    )
    assert resp.status_code == 409


def test_claim_rejects_extra_fields(client: TestClient, origin_app, with_authority):
    """Body schema is strict — unknown fields rejected."""
    resp = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token", "rogue": "field"},
    )
    assert resp.status_code == 422


# The password policy is read in one place (`services/password_policy.py`): a minimum set above
# the default applies to the bootstrap claim and setup as it does to sign-up, and every password
# route answers 404 while password auth is off.

def test_claim_takes_the_minimum_the_setting_names(client: TestClient, origin_app, with_authority):
    from origin.services.platform_settings_service import settings as platform_settings
    platform_settings._values["auth.password.min_length"] = "16"
    resp = client.post(
        "/auth/bootstrap/claim",
        json={"token": "the-secret-token", "password": "fifteen-chars-x"},
    )
    assert resp.status_code == 422, resp.text
    assert "16 characters" in resp.json()["detail"]


def test_setup_takes_the_minimum_the_setting_names(client: TestClient, origin_app, monkeypatch):
    from origin.routers import setup_router
    from origin.services.platform_settings_service import settings as platform_settings
    platform_settings._values["auth.password.min_length"] = "16"
    monkeypatch.setattr(setup_router, "_verify_setup_token", lambda token: None)
    resp = client.post(
        "/setup/complete", headers={"X-Setup-Token": "t"},
        json={"operator": {"email": "operator@example.com", "password": "fifteen-chars-x"}},
    )
    assert resp.status_code == 422, resp.text
    assert "16 characters" in resp.json()["detail"]


@pytest.mark.parametrize("path", [
    "/auth/authorize/password", "/auth/authorize/register", "/auth/password/login",
    "/auth/password/register", "/auth/password/reset-request", "/auth/password/reset-confirm",
])
def test_every_password_route_is_404_while_password_auth_is_off(client: TestClient, origin_app, path):
    from origin.services.platform_settings_service import settings as platform_settings
    platform_settings._values["auth.password.enabled"] = "false"
    resp = client.post(path, json={})
    assert resp.status_code == 404, resp.text
    assert resp.json()["detail"] == "Password auth is disabled"
