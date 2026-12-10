"""Origin names no identity provider that prism has an adapter for.

A provider with its own adapter is named only in that adapter's module in prism
(`prism.trust.identity.<kind>`). Origin reads it through one generic block (`auth.idp.*`), so no
module of Origin's source, tests apart, names an adapter's kind.

A kind that is itself a field of that generic block (prism's `org` adapter, read from
`auth.idp.org`) is a word of the block, not a provider's name, so Origin saying it names nothing.
Every other kind is looked for anywhere in a module's text.
"""
from __future__ import annotations

import re
from pathlib import Path

from prism.trust.identity import known_kinds

SRC = Path(__file__).resolve().parents[1]
TESTS = SRC / "tests"
#: A field of the generic block, as Origin's settings map names it.
FIELD = re.compile(r'"auth\.idp\.([a-z0-9_]+)"')


def _fields() -> set[str]:
    return set(FIELD.findall((SRC / "config.py").read_text(encoding="utf-8-sig")))


def _adapters() -> list[str]:
    return [k for k in known_kinds() if k not in ("oidc", "origin")]


def _named(kinds, fields, modules) -> list[tuple[str, str]]:
    """(kind, module) for each module whose text names a kind that is not a field of the generic block."""
    guarded = [k for k in kinds if k not in fields]
    return [(kind, name) for name, text in modules for kind in guarded if kind in text.lower()]


def test_prism_has_an_adapter_to_guard():
    assert _adapters(), "prism registers an identity adapter"


def test_the_generic_block_s_fields_are_read_from_origin_s_settings():
    assert {"provider", "org", "issuer"} <= _fields()


def test_no_module_of_origin_names_an_adapter_s_kind():
    modules = [(str(p.relative_to(SRC)), p.read_text(encoding="utf-8-sig"))
               for p in SRC.rglob("*.py") if TESTS not in p.parents]
    named = _named(_adapters(), _fields(), modules)
    assert not named, named


def test_a_module_naming_a_vendor_kind_fails_and_the_block_s_own_word_does_not():
    modules = [("services/x.py", 'from prism.trust.identity import acme\nblock = {"org": org}\n')]
    assert _named(["acme", "org"], {"provider", "org"}, modules) == [("acme", "services/x.py")]
    assert _named(["org"], {"provider", "org"}, modules) == []
