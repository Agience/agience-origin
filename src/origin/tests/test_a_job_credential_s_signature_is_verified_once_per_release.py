"""A key share release on a job's delegation verifies the delegation's signature once.

`verify_persona_credential` verifies the token and hands back the claims it verified, and
`verify_job_credential` reads its lifetime, reach and grant from those, so a release costs one RSA
verification, not two.
"""
from __future__ import annotations

from origin.services import auth_verifier
from origin.tests import authority_fixtures as af
from origin.tests import test_a_job_s_delegation_opens_only_its_grant_s_artifacts as _job
from origin.tests import test_background_work_runs_on_a_job_grant as _jobs

custody_client = _jobs.custody_client
people = _jobs.people


def test_a_job_release_verifies_its_delegation_once(custody_client, people, monkeypatch):
    c, alice = custody_client, people["alice"]
    _job._armed(c, alice)
    tok = _job._job_delegation(alice[0])

    real = auth_verifier.verify_token
    seen = []

    def counting(token, *a, **kw):
        if token == tok:
            seen.append(1)
        return real(token, *a, **kw)

    monkeypatch.setattr(auth_verifier, "verify_token", counting)
    r = af.release(c, alice[0], tok, artifact="t-1")
    assert r.status_code == 200, r.text
    assert len(seen) == 1, "the job delegation was verified %d times in one release" % len(seen)


def test_a_refused_job_release_still_verifies_once(custody_client, people, monkeypatch):
    c, alice = custody_client, people["alice"]
    _job._armed(c, alice)
    tok = _job._job_delegation(alice[0])

    real = auth_verifier.verify_token
    seen = []

    def counting(token, *a, **kw):
        if token == tok:
            seen.append(1)
        return real(token, *a, **kw)

    monkeypatch.setattr(auth_verifier, "verify_token", counting)
    assert af.release(c, alice[0], tok, artifact="inbox-1").status_code == 403
    assert len(seen) == 1
