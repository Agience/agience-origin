"""At start Origin uses the `auth.idp` provider's agent directory when a directory client and its
key are set, and none otherwise (`services.agent_directory.from_config`)."""
from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from origin import config
from origin.services import agent_directory
from origin.tests.fake_identity_kind import KIND, ORG, SCOPE


def _pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


@pytest.fixture
def idp(monkeypatch):
    monkeypatch.setattr(config, "IDP_PROVIDER", KIND, raising=False)
    monkeypatch.setattr(config, "IDP_ORG", "corp.example.com", raising=False)
    monkeypatch.setattr(config, "IDP_DIRECTORY_CLIENT_ID", "svc-dir", raising=False)
    monkeypatch.setattr(config, "IDP_DIRECTORY_KEY", _pem(), raising=False)
    yield
    agent_directory.use(None)


def test_the_provider_s_directory_is_used_with_its_grant(idp):
    agent_directory.from_config()
    d = agent_directory._directory
    assert d is not None and agent_directory._provider == KIND
    assert d.org == ORG
    assert d.http is agent_directory._send
    assert d.token.client_id == "svc-dir"
    assert d.token.token_endpoint == f"{ORG}/oauth2/v1/token" and d.token.scope == SCOPE


@pytest.mark.parametrize("unset", ["IDP_PROVIDER", "IDP_DIRECTORY_CLIENT_ID", "IDP_DIRECTORY_KEY"])
def test_no_directory_without_a_provider_a_client_or_a_key(idp, monkeypatch, unset):
    agent_directory.use(object(), "stale")
    monkeypatch.setattr(config, unset, None, raising=False)
    agent_directory.from_config()
    assert agent_directory._directory is None


def test_a_key_that_is_not_a_key_uses_no_directory(idp, monkeypatch):
    monkeypatch.setattr(config, "IDP_DIRECTORY_KEY", "not a key", raising=False)
    agent_directory.from_config()
    assert agent_directory._directory is None


def test_a_provider_with_no_directory_uses_none(idp, monkeypatch):
    monkeypatch.setattr(config, "IDP_PROVIDER", "oidc", raising=False)
    monkeypatch.setattr(config, "IDP_ISSUER", "https://idp.test", raising=False)
    agent_directory.from_config()
    assert agent_directory._directory is None
