"""The groups an identity provider pushes by SCIM 2.0: `scim_groups` and `scim_group_members`.

Revision ID: 0038_scim_groups
Revises: 0037_decision_tables

A node that already has the tables is left as it is. `downgrade()` keeps them: dropping a group
table would forget what the provider pushed, and a later upgrade would not get it back.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0038_scim_groups"
down_revision: Union[str, None] = "0037_decision_tables"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    inspect = sa.inspect(op.get_bind())
    if not inspect.has_table("scim_groups"):
        op.create_table(
            "scim_groups",
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("provider", sa.String(256), nullable=False),
            sa.Column("display_name", sa.String(256), nullable=False),
            sa.Column("external_id", sa.String(256), nullable=True),
            sa.Column("created_time", sa.DateTime(timezone=True), nullable=False),
            sa.Column("modified_time", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_scim_groups_provider", "scim_groups", ["provider"])
        op.create_index("ux_scim_group_name", "scim_groups", ["provider", "display_name"], unique=True)
    if not inspect.has_table("scim_group_members"):
        op.create_table(
            "scim_group_members",
            sa.Column("group_id", sa.Uuid(), sa.ForeignKey("scim_groups.id", ondelete="CASCADE"),
                      primary_key=True),
            sa.Column("person_id", sa.Uuid(), sa.ForeignKey("persons.id", ondelete="CASCADE"),
                      primary_key=True),
        )
        op.create_index("ix_scim_group_members_person_id", "scim_group_members", ["person_id"])


def downgrade() -> None:
    # Kept on purpose: see the module note.
    pass
