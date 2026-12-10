"""core_invites: an invite on an item only Mantle's core holds.

Revision ID: 0043_core_invites
Revises: 0042_step_up_proof

Additive: one table. Origin keeps what is about the invitee (their address's digest, the token's
hash, the name the owner confirmed, the sender) and the opaque id Mantle gave the item; the core
decides reach and writes the grant on claim (`services.core_invites`).
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0043_core_invites"
down_revision: Union[str, None] = "0042_step_up_proof"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if "core_invites" in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        "core_invites",
        sa.Column("invite_id", sa.String(128), primary_key=True),
        sa.Column("resource_id", sa.String(128), nullable=False),
        sa.Column("target_digest", sa.String(64), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("resource_name", sa.String(120), nullable=False),
        sa.Column("inviter", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("claimed_by", sa.String(64), nullable=True),
        sa.Column("declined_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_core_invites_target_digest", "core_invites", ["target_digest"])


def downgrade() -> None:
    op.drop_index("ix_core_invites_target_digest", table_name="core_invites")
    op.drop_table("core_invites")
