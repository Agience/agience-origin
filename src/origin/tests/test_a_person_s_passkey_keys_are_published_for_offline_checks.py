"""A person's passkey public keys are published (GET /auth/passkey/keys/{person_id}, no token),
so anyone can check offline what the person signed with a passkey, a permission slip above all:
the relying party id and, per credential, its id and its key as SPKI PEM. The key published is
the passkey's own, and an assertion it made verifies by it."""
from __future__ import annotations

import hashlib
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from origin.tests import authority_fixtures as af
from origin.tests import operator_console_fixtures as oc
from origin.tests import test_a_key_share_is_released_only_to_mantle as _shares

custody_client = _shares.custody_client


def test_a_person_s_passkey_keys_are_published_without_a_token(custody_client):
    pid, _ = af.person("kai", email="kai@x.test")
    first, second = oc.Authenticator().register(pid), oc.Authenticator().register(pid)
    r = custody_client.get(f"/auth/passkey/keys/{pid}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["rp_id"]
    by_id = {k["credential_id"]: serialization.load_pem_public_key(k["public_key_pem"].encode())
             for k in body["keys"]}
    assert set(by_id) == {oc._b64(first.cred_id), oc._b64(second.cred_id)}
    key = by_id[oc._b64(first.cred_id)]
    assert key.public_numbers() == first.key.public_key().public_numbers()
    signed = hashlib.sha256(b"slip").digest()
    key.verify(first.key.sign(signed, ec.ECDSA(hashes.SHA256())), signed, ec.ECDSA(hashes.SHA256()))


def test_the_slip_page_is_served_only_for_the_app_with_a_slip(custody_client, monkeypatch):
    from origin import config
    monkeypatch.setattr(config, "APP_URI", "https://my.agience.test")
    monkeypatch.setattr(config, "FACET_URIS", [])
    assert custody_client.get("/slip", params={"back": "https://evil.test", "slip": "e30"}).status_code == 400
    assert custody_client.get("/slip", params={"back": "https://my.agience.test"}).status_code == 400
    r = custody_client.get("/slip", params={"back": "https://my.agience.test", "slip": "e30"})
    assert r.status_code == 200 and "slip-page.js" in r.text
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_a_person_with_no_passkey_has_no_keys_and_a_non_id_is_not_found(custody_client):
    pid, _ = af.person("noa", email="noa@x.test")
    assert custody_client.get(f"/auth/passkey/keys/{pid}").json()["keys"] == []
    assert custody_client.get(f"/auth/passkey/keys/{uuid.uuid4()}").json()["keys"] == []
    assert custody_client.get("/auth/passkey/keys/not-an-id").status_code == 404
