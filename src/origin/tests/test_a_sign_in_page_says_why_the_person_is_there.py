"""Both sign-in pages carry the line that says why the person is there, and load the script that fills
it from `?reason=` (web/signin-reason.js, whose behaviour js/signin_reason.test.cjs runs); the
logout page sends a person it returns to Origin's own sign-in page with `reason=signed_out`."""
from __future__ import annotations

import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "web"
ROUTERS = Path(__file__).resolve().parents[1] / "routers"


def _carries_the_reason_line(html: str) -> None:
    assert re.search(r'<p class="msg ok hidden" id="reason" role="status"></p>', html), "no #reason line"
    assert '<script src="/web/signin-reason.js"></script>' in html, "signin-reason.js not loaded"


def test_the_sign_in_page_carries_the_reason_line():
    _carries_the_reason_line((WEB / "index.html").read_text(encoding="utf-8"))


def test_the_authorize_sign_in_page_carries_the_reason_line():
    _carries_the_reason_line((ROUTERS / "auth_router.py").read_text(encoding="utf-8"))


def test_signing_out_to_origin_s_own_page_names_the_reason():
    js = (WEB / "logout-page.js").read_text(encoding="utf-8")
    assert 'let to = "/?reason=signed_out";' in js
