"""The hourly sweep deletes OTP codes and passkey challenges past their keeping, and keeps the
rest. Each is written by an unauthenticated request, so nothing else bounds either table."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from origin.db.base import Base
from origin.services.hourly_sweep import sweep

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def db() -> Session:
    import origin.models  # noqa: F401 — registers models on Base.metadata

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    with Session(engine) as session:
        yield session


def _code(db, expires_at):
    from origin.models.otp_code import OtpCode
    db.add(OtpCode(email=f"{uuid.uuid4().hex}@example.test", code_hash="h", expires_at=expires_at,
                   attempts=0, used=False, created_time=expires_at - timedelta(minutes=10)))


def _challenge(db, expires_at, used=False):
    from origin.models.passkey_challenge import PasskeyChallenge
    db.add(PasskeyChallenge(challenge=uuid.uuid4().hex, purpose="login", expires_at=expires_at,
                            used=used, created_time=expires_at - timedelta(minutes=5)))


def _count(db, model):
    return db.execute(select(func.count()).select_from(model)).scalar_one()


def test_one_sweep_deletes_expired_codes_and_challenges_and_keeps_the_rest(db):
    from origin.models.otp_code import OtpCode
    from origin.models.passkey_challenge import PasskeyChallenge

    _code(db, NOW - timedelta(days=2))                 # a day past expiry: deleted
    _code(db, NOW - timedelta(hours=2))                # expired, still counts guesses: kept
    _code(db, NOW + timedelta(minutes=5))              # live: kept
    _challenge(db, NOW - timedelta(hours=2))           # an hour past expiry: deleted
    _challenge(db, NOW + timedelta(minutes=5), used=True)   # spent: deleted
    _challenge(db, NOW + timedelta(minutes=5))         # live: kept
    db.commit()

    done = sweep(db, now=NOW)

    assert done["otp codes"] == 1 and done["passkey challenges"] == 2
    assert _count(db, OtpCode) == 2
    assert _count(db, PasskeyChallenge) == 1
    assert sweep(db, now=NOW)["otp codes"] == 0           # nothing left to delete


def test_a_failing_part_leaves_the_others_done(db, monkeypatch):
    from origin.db import otp_codes
    from origin.models.passkey_challenge import PasskeyChallenge

    def boom(*_a, **_k):
        raise RuntimeError("otp table locked")

    monkeypatch.setattr(otp_codes, "delete_expired", boom)
    _challenge(db, NOW - timedelta(hours=2))
    db.commit()
    done = sweep(db, now=NOW)
    assert "otp codes" not in done and done["passkey challenges"] == 1
    assert _count(db, PasskeyChallenge) == 0


def test_the_hourly_task_runs_the_sweep():
    import inspect

    from origin import main
    assert "sweep(session)" in inspect.getsource(main._sweep_hourly)
