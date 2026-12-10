"""person_step_ups.proof_acr and proof_auth_time: an approval's proof at the person's provider.

Revision ID: 0042_step_up_proof
Revises: 0041_ledger_row_key

Additive: two nullable columns. A step-up approved at the person's identity provider
(`services.provider_approval`) keeps the approved token's `acr` and `auth_time` here.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0042_step_up_proof"
down_revision: Union[str, None] = "0041_ledger_row_key"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    have = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("person_step_ups")}
    with op.batch_alter_table("person_step_ups") as batch:
        if "proof_acr" not in have:
            batch.add_column(sa.Column("proof_acr", sa.String(256), nullable=True))
        if "proof_auth_time" not in have:
            batch.add_column(sa.Column("proof_auth_time", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("person_step_ups") as batch:
        batch.drop_column("proof_auth_time")
        batch.drop_column("proof_acr")
