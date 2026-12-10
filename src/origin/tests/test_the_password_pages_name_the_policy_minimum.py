"""The sign-in and reset pages name and check the password minimum the server enforces.

The register form (`/login`, web/index.html) and the reset form (`/reset-password`) carry the minimum
as their password input's `data-minlen`, rendered from services.password_policy, and their scripts
read it there for the hint and the refusal, so `auth.password.min_length` applies on the page as on
the server.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "web"


@pytest.fixture
def client(origin_app, monkeypatch):
    from fastapi.testclient import TestClient
    from origin.services import password_policy

    monkeypatch.setattr(password_policy, "min_length", lambda: 16)
    with TestClient(origin_app) as c:
        yield c


@pytest.mark.parametrize("path,field", [("/login", "rpassword"), ("/reset-password", "np")])
def test_a_password_page_carries_the_policy_minimum(client, path, field):
    r = client.get(path)
    assert r.status_code == 200, path
    tag = re.search(r'<input id="%s"[^>]*>' % field, r.text)
    assert tag, (path, field)
    assert 'data-minlen="16"' in tag.group(0), tag.group(0)
    assert 'placeholder="At least 16 characters"' in tag.group(0), tag.group(0)
    assert "__MINLEN__" not in r.text and "At least 12 characters" not in r.text


@pytest.mark.parametrize("script,field", [("index-page.js", "rpassword"), ("reset-password-page.js", "np")])
def test_a_password_script_reads_the_minimum_from_its_field(script, field):
    js = (WEB / script).read_text(encoding="utf-8")
    assert re.search(r'\$\("#%s"\)\.dataset\.minlen' % field, js) or "e.target.dataset.minlen" in js, script
    own = re.search(r'\$\("#%s"\)\.value\.length\s*[<>]=?\s*\d|\bv\.length\s*[<>]=?\s*\d' % field, js)
    assert not own, "the password's length checked against a number of its own: %s" % script
    assert "12 characters" not in js, script
