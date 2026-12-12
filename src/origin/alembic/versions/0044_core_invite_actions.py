"""core_invites.actions: what a core invite grants, as its maker sent it.

Revision ID: 0044_core_invite_actions
Revises: 0043_core_invites

Additive: one nullable column. The invite page names the role an invite grants (BUG-134); for an
invite on an item only Mantle's core holds, Origin keeps the actions its maker sent with the mail,
as it keeps the name the owner confirmed. Reach stays the core's. A row kept before this column
has none, and its page names no role.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0044_core_invite_actions"
down_revision: Union[str, None] = "0043_core_invites"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("core_invites")}
    if "actions" not in cols:
        op.add_column("core_invites", sa.Column("actions", sa.String(120), nullable=True))


def downgrade() -> None:
    op.drop_column("core_invites", "actions")
