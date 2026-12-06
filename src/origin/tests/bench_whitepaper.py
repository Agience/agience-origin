"""Latencies for the Agience whitepaper, section 10: Origin's side.

Not part of the suite (the name does not match `test_*`); run it by path:

    BENCH_OUT=bench.json pytest src/origin/tests/bench_whitepaper.py -s -p no:cacheprovider

It runs in-process over the same app and SQLite engine the suite uses (`origin_app`), with a
replica built the way production builds it (co-signed entries). Each measurement is the wall time
of one call, from request to response, over `REPS` calls; reported as median and 95th percentile
(nearest rank) in milliseconds, with the commit measured.

* sign-in: `POST /auth/password/login` for a person with a real password hash (the KDF included).
* delegation issue: `POST /auth/me/authority/narrow` to `iris` in the person's Origin session.
* reach decision: `authority_ledger.reach(db).reaches(subject, collection, "read")` for a subject
  holding N grants, N in `GRANTS`, each on its own collection under one workspace.
* share release: `GET /internal/key-shares/ck:<collection>` (Origin's leg of a key release: the
  service token and acting credential checked, the walk, the share read), at each N.
* ledger append: the owner's grant of read to the reader on a collection, appended through
  `authority_ledger.session_entry` (decided, chained, written), bucketed by ledger length.
"""
from __future__ import annotations

import json
import math
import os
import statistics
import subprocess
import time
from pathlib import Path

from origin.tests import authority_fixtures as af
from origin.tests import test_a_key_share_is_released_only_to_mantle as _shares

custody_client = _shares.custody_client

GRANTS = (10, 100, 1000)
REPS = {"sign_in": 50, "delegation_issue": 200, "reach": 500, "release": 200}
PASSWORD = "a-long-bench-password-7Qx!"


def _stats(samples_ns: list) -> dict:
    ms = sorted(s / 1e6 for s in samples_ns)
    return {"n": len(ms), "median_ms": round(statistics.median(ms), 3),
            "p95_ms": round(ms[math.ceil(0.95 * len(ms)) - 1], 3)}


def _timed(fn) -> int:
    t = time.perf_counter_ns()
    fn()
    return time.perf_counter_ns() - t


def _commit() -> str:
    here = Path(__file__).resolve().parent
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=here, capture_output=True, text=True,
                         check=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "--", "src"], cwd=here.parents[2],
                           capture_output=True, text=True, check=True).stdout.strip()
    return sha + ("-dirty" if dirty else "")


def _sign_in(c) -> dict:
    from origin.db import persons as db_persons
    from origin.db.session import SessionLocal
    from origin.services import guess_budget
    from origin.services.auth_service import hash_password

    email = "bench@x.test"
    with SessionLocal() as db:
        db_persons.create(db, {"email": email, "username": "bench", "name": "B",
                               "email_verified": True, "password_hash": hash_password(PASSWORD)})
        db.commit()
    out = []
    for _ in range(REPS["sign_in"]):
        guess_budget.reset()
        r = None

        def call():
            nonlocal r
            r = c.post("/auth/password/login", json={"identifier": email, "password": PASSWORD})
        out.append(_timed(call))
        assert r.status_code == 200, r.text
    return _stats(out)


def _delegation_issue(c, person_id: str) -> dict:
    from origin import config
    from origin.tests import operator_console_fixtures as oc

    oc.origin_page_session(c, person_id)
    headers = {"Origin": config.APP_URI or config.ORIGIN_URI, "X-Origin-Session": "1"}
    out = []
    for _ in range(REPS["delegation_issue"]):
        r = None

        def call():
            nonlocal r
            r = c.post("/auth/me/authority/narrow", json={"audience": "iris"}, headers=headers)
        out.append(_timed(call))
        assert r.status_code == 200, r.text
        assert r.json()["access_token"]
    return _stats(out)


def _append(person_id: str, entry: dict) -> int:
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger

    def call():
        with SessionLocal() as db:
            authority_ledger.session_entry(db, person_id, entry, None)
    return _timed(call)


def _ledger_length() -> int:
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger

    with SessionLocal() as db:
        return authority_ledger.head(db)[0]


def _reach(subject: str, node: str) -> dict:
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger

    out = []
    with SessionLocal() as db:
        for _ in range(REPS["reach"]):
            got = None

            def call():
                nonlocal got
                got = authority_ledger.reach(db).reaches(subject, node, "read")
            out.append(_timed(call))
            assert got is True
    return _stats(out)


def _release(c, principal: str, credential: str) -> dict:
    out = []
    for _ in range(REPS["release"]):
        tok = _shares._token("GET", principal)
        r = None

        def call():
            nonlocal r
            r = c.get(f"/internal/key-shares/{principal}",
                      headers={"Authorization": f"Bearer {tok}", "X-Acting-Credential": credential})
        out.append(_timed(call))
        assert r.status_code == 200, r.text
    return _stats(out)


def test_bench_whitepaper(custody_client):
    c = custody_client
    alice_id, alice = af.person("alice")
    bob_id, bob = af.person("bob")
    every = ["read", "share", "admin", "create", "add"]
    af.ok(af.submit(c, alice, af.root("W")))
    af.ok(af.submit(c, alice, af.grant("g-aw", alice_id, "W", every)))

    result = {"repo": "agience-origin", "commit": _commit(),
              "script": "src/origin/tests/bench_whitepaper.py",
              "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "sign_in": _sign_in(c), "delegation_issue": _delegation_issue(c, alice_id),
              "reach": {}, "release": {}, "ledger_append": {}}

    held, appends = 0, {}
    for n in GRANTS:
        bucket = appends.setdefault(f"{held}-{n}", [])
        for i in range(held, n):
            # The collection and its owner's creation grant, in a submission batch of their own
            # (a batch closes after `BATCH_WINDOW_SECONDS`).
            af.ok(af.submit(c, alice, af.edge("W", f"C{i}"), batch=f"C{i}"))
            af.ok(af.submit(c, alice, af.grant(f"g-a{i}", alice_id, f"C{i}", every), batch=f"C{i}"))
            length = _ledger_length()
            bucket.append(_append(alice_id, af.grant(f"g-b{i}", bob_id, f"C{i}", ["read"])))
            assert _ledger_length() == length + 1
        held = n
        assert af.store_share(c, f"ck:C{n // 2}").status_code == 200
        result["reach"][str(n)] = _reach(bob_id, f"C{n // 2}")
        result["release"][str(n)] = _release(c, f"ck:C{n // 2}", bob)
    for k, v in appends.items():
        result["ledger_append"][k] = _stats(v)
    result["ledger_append"]["all"] = _stats([s for v in appends.values() for s in v])

    text = json.dumps(result, indent=2)
    print(text)
    out = os.environ.get("BENCH_OUT")
    if out:
        Path(out).write_text(text + "\n", encoding="utf-8")
