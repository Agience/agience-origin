"""A key member's name, the role it gives the key there: `authority_grants.name`.

Revision ID: 0040_key_member_name
Revises: 0039_signout_notices

A node that already has the column is left as it is. Every grant made before has no name.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0040_key_member_name"
down_revision: Union[str, None] = "0039_signout_notices"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("authority_grants")}
    if "name" not in cols:
        op.add_column("authority_grants", sa.Column("name", sa.String(128), nullable=True))


def downgrade() -> None:
    op.drop_column("authority_grants", "name")
