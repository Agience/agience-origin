"""A slow request is logged with its route template and how long it held a database connection.

Origin's journal showed the requests that timed out waiting for a database connection, never the
ones holding the connections. Each request over `ORIGIN_SLOW_REQUEST_S` now writes one line with
its route template (no id, principal or query text), its time, and the time it held pooled
connections.
"""
from __future__ import annotations

import logging
import re
import time

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.pool import StaticPool

from origin.services import slow_requests

SLOW = "agience.origin.slow"


def _lines(caplog):
    return [r.getMessage() for r in caplog.records if r.name == SLOW]


def _app():
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    slow_requests.watch(engine)
    app = FastAPI()

    @app.get("/things/{thing_id}")
    def _thing(thing_id: str):
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            time.sleep(0.3)                     # the request's work, with the connection held
        return {"ok": True}

    app.add_middleware(slow_requests.SlowRequests)
    return app


def test_a_slow_request_names_its_route_template_and_its_hold(monkeypatch, caplog):
    monkeypatch.setenv("ORIGIN_SLOW_REQUEST_S", "0.2")
    with caplog.at_level(logging.WARNING, logger=SLOW), TestClient(_app()) as c:
        assert c.get("/things/thing-7731?who=someone").status_code == 200
    (line,) = _lines(caplog)
    assert line.startswith("slow request: GET /things/{thing_id} took ")
    assert "thing-7731" not in line and "someone" not in line
    held = float(re.search(r"held a database connection ([\d.]+) s over 1 checkouts", line).group(1))
    assert held >= 0.3


def test_a_quick_request_writes_nothing(monkeypatch, caplog):
    monkeypatch.setenv("ORIGIN_SLOW_REQUEST_S", "5")
    with caplog.at_level(logging.WARNING, logger=SLOW), TestClient(_app()) as c:
        c.get("/things/x")
    assert _lines(caplog) == []


def test_origin_logs_its_own_slow_requests(client, monkeypatch, caplog):
    monkeypatch.setenv("ORIGIN_SLOW_REQUEST_S", "0")
    with caplog.at_level(logging.WARNING, logger=SLOW):
        assert client.get("/.well-known/openid-configuration").status_code == 200
        client.get("/no/such/route-5521")
    lines = _lines(caplog)
    assert any(line.startswith("slow request: GET /.well-known/openid-configuration took ") for line in lines)
    assert any(line.startswith("slow request: GET unmatched took ") for line in lines)
    assert not any("route-5521" in line for line in lines)
