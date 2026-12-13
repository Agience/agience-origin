"""An identity assertion (ID-JAG) from a trusted provider becomes Origin's delegation, under policy.

`POST /auth/token` with the JWT bearer grant takes an ID-JAG addressed to this authority from an
issuer in `ID_JAG_ISSUERS`, and answers, with no consent prompt, with the delegation Mantle accepts
when the issuer's admin policy allows the assertion's client for the person it names. A client the
policy does not name is refused. The issuer here is a fake one: a key made in the test, published
inline in its block.
"""
from __future__ import annotations

import base64
import time
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jose import jwt

GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TYP = "oauth-id-jag+jwt"
ISS = "https://idp.example/oauth2/default"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _keypair(kid: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    n = key.public_key().public_numbers()
    return pem, {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
                 "n": _b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")),
                 "e": _b64u(n.e.to_bytes((n.e.bit_length() + 7) // 8, "big"))}


PEM, JWK = _keypair("p1")


def _jag(aud=None, sub="u-1", client="agent-7", ttl=300, iss=ISS, pem=PEM, typ=TYP, **extra):
    from origin import config

    now = int(time.time())
    claims = {"iss": iss, "sub": sub, "aud": aud or config.AUTHORITY_ISSUER, "iat": now,
              "exp": now + ttl, "client_id": client, "jti": uuid.uuid4().hex, **extra}
    return jwt.encode(claims, pem, "RS256", headers={"kid": "p1", "typ": typ})


@pytest.fixture
def idp(origin_app, monkeypatch):
    from origin import config
    from origin.db.base import Base
    from origin.db.session import get_engine

    monkeypatch.setattr(config, "ID_JAG_ISSUERS", [
        {"provider": "oidc", "issuer": ISS, "name": "acme", "jwks": {"keys": [JWK]},
         "groups_claim": "groups",
         "allow": [{"client_id": "agent-7", "people": ["*"]},
                   {"client_id": "agent-9", "groups": ["finance"]}]}])
    with TestClient(origin_app) as c:
        Base.metadata.create_all(get_engine())
        yield c


def _person(subject="u-1", provider="acme", email="p@example.com") -> str:
    from origin.db import person_identities as db_identities
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal

    with SessionLocal() as db:
        person = db_persons.create(db, {"email": email, "name": "Person", "email_verified": True})
        db_identities.add(db, person_id=person.id, method="oidc", provider=provider,
                          subject=subject, verified=True)
        db.commit()
        return str(person.id)


def _grant(c, assertion):
    return c.post("/auth/token", data={"grant_type": GRANT, "assertion": assertion})


def test_an_allowed_client_gets_the_delegation_mantle_accepts_with_no_consent(idp):
    from origin import config
    from origin.db.session import SessionLocal
    from origin.models.key_custody import DelegationRecord

    pid = _person()
    jag = _jag(ttl=120)
    r = _grant(idp, jag)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token_type"] == "Bearer" and 0 < body["expires_in"] <= 120
    claims = jwt.get_unverified_claims(body["access_token"])
    assert claims["iss"] == config.AUTHORITY_ISSUER and claims["aud"] == "mantle"
    assert claims["principal_type"] == "delegation" and claims["sub"] == pid
    assert claims["act"] == {"sub": "acme:agent-7"}
    assert claims["exp"] <= jwt.get_unverified_claims(jag)["exp"], "never past the assertion"
    with SessionLocal() as db:
        rec = db.get(DelegationRecord, claims["jti"])
        assert rec is not None and rec.subject == pid and rec.audience == "mantle"
    assert _grant(idp, jag).status_code == 401, "an assertion is spent once"


def test_a_client_the_policy_does_not_allow_is_refused(idp):
    _person()
    r = _grant(idp, _jag(client="agent-unknown"))
    assert r.status_code == 403 and "policy" in r.text
    # A rule by group allows only the people whose assertion carries the group.
    assert _grant(idp, _jag(client="agent-9")).status_code == 403
    assert _grant(idp, _jag(client="agent-9", groups=["finance"])).status_code == 200


def test_a_rule_naming_people_allows_only_them(idp, monkeypatch):
    from origin import config

    pid = _person()
    other = _person(subject="u-2", email="q@example.com")
    monkeypatch.setattr(config, "ID_JAG_ISSUERS", [
        dict(config.ID_JAG_ISSUERS[0], allow=[{"client_id": "agent-7", "people": [pid]}])])
    assert _grant(idp, _jag()).status_code == 200
    assert _grant(idp, _jag(sub="u-2")).status_code == 403, other


def test_what_the_grant_refuses(idp):
    from datetime import datetime, timezone

    from origin.db.session import SessionLocal
    from origin.services import person_service

    pid = _person()
    other_pem, _ = _keypair("p1")
    assert _grant(idp, _jag(aud="api://elsewhere")).status_code == 401, "not addressed here"
    assert _grant(idp, _jag(typ="JWT")).status_code == 401, "an access token is no assertion"
    assert _grant(idp, _jag(pem=other_pem)).status_code == 401, "a forged signature"
    assert _grant(idp, _jag(ttl=-10)).status_code == 401, "an expired assertion"
    assert _grant(idp, _jag(iss="https://elsewhere.example")).status_code == 401, "untrusted"
    assert _grant(idp, _jag(jti=None)).status_code == 401, "no jti to spend"
    assert _grant(idp, _jag(sub="nobody-here")).status_code == 403, "no such identity"
    assert _grant(idp, "not-a-jwt").status_code == 401
    with SessionLocal() as db:
        person_service.get_user_by_id(db, pid).deactivated_at = datetime.now(timezone.utc)
        db.commit()
    assert _grant(idp, _jag()).status_code == 403, "a deactivated person"


def test_with_no_issuer_configured_an_assertion_is_refused_and_not_advertised(client):
    from origin import config

    assert config.ID_JAG_ISSUERS == []
    assert _grant(client, _jag()).status_code == 401
    body = client.get("/.well-known/openid-configuration").json()
    assert GRANT not in body["grant_types_supported"]


def test_discovery_lists_the_grant_once_an_issuer_is_trusted(idp):
    body = idp.get("/.well-known/openid-configuration").json()
    assert GRANT in body["grant_types_supported"]
