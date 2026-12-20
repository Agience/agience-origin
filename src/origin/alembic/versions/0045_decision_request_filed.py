"""decision_requests.filed: the approval artifact each approver's Inbox holds for the request.

Revision ID: 0045_decision_request_filed
Revises: 0044_core_invite_actions

Additive: one nullable column, {person id: artifact id}, which Origin reads a decision back from. A
request kept before this column filed none, and is decided on Origin's page as before.
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0045_decision_request_filed"
down_revision: Union[str, None] = "0044_core_invite_actions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("decision_requests")}
    if "filed" not in cols:
        op.add_column("decision_requests", sa.Column("filed", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("decision_requests", "filed")
