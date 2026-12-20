"""An entry that restates what Origin already holds changes nothing, so it answers unchanged
whoever sends it. A persona, which makes no root, still restates a root Origin holds: Mantle
journals a collection's root again when it mints that collection's first key on a persona's write.
What a persona may not make is still refused."""
from __future__ import annotations

import pytest

from origin.tests import authority_fixtures as af
from origin.tests import test_a_key_share_is_released_only_to_mantle as _shares
from origin.tests.test_origin_co_signs_only_changes_the_actor_may_make import world  # noqa: F401

custody_client = _shares.custody_client
PERSONA = "00000000-0000-0000-0000-0000000beef1"


def _decide(entry: dict):
    from origin.db.session import SessionLocal
    from origin.services import authority_ledger
    with SessionLocal() as db:
        ctx = authority_ledger.Context(actor=PERSONA, kind=authority_ledger.PERSONA)
        return authority_ledger.decide(db, ctx, entry)


@pytest.mark.usefixtures("custody_client", "world")
def test_a_persona_restating_a_root_origin_holds_is_answered_unchanged():
    assert _decide(af.root("W")) is None


@pytest.mark.usefixtures("custody_client", "world")
def test_a_persona_still_makes_no_new_root():
    from origin.services import authority_ledger
    with pytest.raises(authority_ledger.EntryRefused, match="persona"):
        _decide(af.root("N"))


@pytest.mark.usefixtures("custody_client", "world")
def test_a_persona_still_registers_no_root_under_another():
    from origin.services import authority_ledger
    with pytest.raises(authority_ledger.EntryRefused):
        _decide(af.root("W", "Z"))
