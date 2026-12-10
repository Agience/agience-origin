"""A made-up identity provider kind, registered through prism's provider contract as a vendor
adapter is, so Origin's tests read a provider block, its issuer and its agent directory without
naming any real provider.

The block is `{"provider": KIND, "org": "https://<org>", "authorization_server": "<id>"}`: the issuer
is `<org>/oauth2/<id>` (`default` when no id is given), and an explicit `issuer` wins. Its agent
directory is reached at the org's token endpoint, `<org>/oauth2/v1/token`, with `SCOPE`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple

from prism.trust.identity import Capability, IdentityProvider, ProviderError, register

KIND = "corpid"
ORG = "https://corp.example.com"
SCOPE = "agents.manage"


@dataclass
class FakeAgentDirectory:
    """What `directory(http, token=...)` was given, for a test to read."""
    http: Any
    org: str
    token: Any


@register(KIND)
class FakeProvider(IdentityProvider):
    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "FakeProvider":
        if cfg.get("issuer"):
            issuer = str(cfg["issuer"]).rstrip("/")
        else:
            org = str(cfg.get("org") or "").rstrip("/")
            if not org.startswith("https://"):
                raise ProviderError("the fake kind needs its org as an https URL, or an issuer")
            issuer = f"{org}/oauth2/{cfg.get('authorization_server') or 'default'}"
        return cls(issuer=issuer, audience=cfg.get("audience"),
                   capabilities=Capability.DISCOVERY | Capability.AGENT_DIRECTORY)

    def _org(self) -> str:
        return self.issuer.split("/oauth2/", 1)[0].rstrip("/")

    def directory_grant(self) -> Optional[Tuple[str, str]]:
        return f"{self._org()}/oauth2/v1/token", SCOPE

    def directory(self, http=None, *, token=None) -> FakeAgentDirectory:
        return FakeAgentDirectory(http=http, org=self._org(), token=token)
