"""A person's sign-in narrowed to Mantle's home routes (mantle-login's, scope `mantle:home`) is a
narrowed delegation at Origin, and it acts on one share only: the person's own master key's, which
enrolling their home node mints and exports. Ember's narrowed delegation acts on no share, and a
home sign-in acts on no one else's."""
from __future__ import annotations

from origin.tests import authority_fixtures as af
from origin.tests import test_a_key_share_is_released_only_to_mantle as _shares

custody_client = _shares.custody_client


def _verified(person_id, audience, scopes):
    from origin.db.session import SessionLocal
    from origin.services import share_credentials
    from origin.services.auth_service import issue_narrow_delegation

    with SessionLocal() as db:
        return share_credentials.verify_share_credential(
            db, issue_narrow_delegation(person_id, audience, scopes))


def test_a_home_sign_in_is_a_narrowed_delegation_on_its_own_master_key_only(custody_client):
    from origin.services.share_credentials import narrowed_on_own_key

    alice, bob = af.person("Alice"), af.person("Bob")
    home = _verified(alice[0], "mantle", ["mantle:home"])
    assert home.kind == "narrowed" and home.subject == alice[0]
    assert home.scopes == ("mantle:home",)
    assert narrowed_on_own_key(home, alice[0])
    assert not narrowed_on_own_key(home, bob[0])


def test_ember_s_delegation_acts_on_no_share(custody_client):
    from origin.services.share_credentials import narrowed_on_own_key

    alice = af.person("Alice")
    ember = _verified(alice[0], "ember", ["ember:memory", "ember:read"])
    assert ember.kind == "narrowed"
    assert not narrowed_on_own_key(ember, alice[0])
