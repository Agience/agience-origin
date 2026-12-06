"""The sign-out notices the authority service has not yet taken: `signout_notices`.

Revision ID: 0039_signout_notices
Revises: 0038_scim_groups

A node that already has the table is left as it is. `downgrade()` keeps it: a notice dropped would
leave the authority service admitting a signed-out person's credentials until they expire.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0039_signout_notices"
down_revision: Union[str, None] = "0038_scim_groups"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if not sa.inspect(op.get_bind()).has_table("signout_notices"):
        op.create_table(
            "signout_notices",
            sa.Column("jti", sa.String(64), primary_key=True),
            sa.Column("token", sa.Text(), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    # Kept on purpose: see the module note.
    pass
