"""Make, or turn off, an identity provider's SCIM credential.

    python -m origin.scripts.scim_credential --client-id <provider> --owner <person id or email>
    python -m origin.scripts.scim_credential --client-id <provider> --off

Run on Origin's host, as Origin's own user. Making one prints the bearer the provider sends,
`<client_id>:<secret>`, once; Origin keeps only the secret's hash. The provider pastes it into its
SCIM connection (an HTTP header bearer token) with the base URL `https://<origin>/scim/v2`.
`--off` turns the credential off at once: the provider's next request is refused.
"""
from __future__ import annotations

import argparse
import secrets
import sys
import uuid


def main(argv=None, out=print) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--client-id", required=True, help="the provider's name, e.g. its tenant")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--owner", help="the person who answers for this credential")
    g.add_argument("--off", action="store_true")
    args = ap.parse_args(argv)
    if ":" in args.client_id:
        out("a client id has no ':' (the bearer is <client_id>:<secret>)")
        return 2
    import bcrypt
    from origin.db import server_credentials
    from origin.db.session import SessionLocal, init_engine
    from origin.services import person_service, scim
    init_engine()
    with SessionLocal() as db:
        row = server_credentials.get_by_client_id(db, args.client_id)
        if args.off:
            if row is None:
                out(f"no credential {args.client_id!r}")
                return 1
            row.is_active = False
            db.commit()
            scim.forget_verified()
            out(f"{args.client_id}: off")
            return 0
        if row is not None:
            out(f"a credential {args.client_id!r} exists; turn it off or choose another client id")
            return 1
        owner = person_service.find(db, args.owner)
        if owner is None:
            out(f"no person is named {args.owner!r}")
            return 1
        secret = secrets.token_urlsafe(32)
        server_credentials.create(db, {
            "client_id": args.client_id, "name": f"SCIM: {args.client_id}", "authority": "scim",
            "host_id": uuid.uuid4(), "server_id": uuid.uuid4(), "user_id": owner.id,
            "scopes": [scim.SCOPE], "resource_filters": {}, "is_active": True,
            "secret_hash": bcrypt.hashpw(secret.encode(), bcrypt.gensalt()).decode(),
        })
        db.commit()
    out(f"Bearer {args.client_id}:{secret}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
