"""The replica row each ledger entry writes: `authority_ledger.row_key` and `edge_dst`, indexed with
`seq`, so the entry before one on the same row is one indexed read, never a walk of the log.

Revision ID: 0041_ledger_row_key
Revises: 0040_key_member_name

Every entry already in the ledger is filled from its body, in batches. A node that already has the
columns is filled where they are empty. The entries' hashes and signatures do not cover these
columns, so nothing in the chain changes.
"""
import json
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0041_ledger_row_key"
down_revision: Union[str, None] = "0040_key_member_name"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: Entries read and filled per statement batch.
BATCH = 2000


def _keys(kind: str, body: dict):
    """The row key and edge dst, as `services.authority_ledger.row_key_of` and `edge_dst_of`."""
    try:
        if kind in ("grant", "key"):
            return "\n".join((kind, body["grant_id"])), None
        if kind in ("edge.add", "edge.remove"):
            return "\n".join(("edge", body["src"], body["dst"])), body["dst"]
    except (KeyError, TypeError):
        pass
    return None, None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = {c["name"] for c in insp.get_columns("authority_ledger")}
    if "row_key" not in cols:
        op.add_column("authority_ledger", sa.Column("row_key", sa.String(300), nullable=True))
    if "edge_dst" not in cols:
        op.add_column("authority_ledger", sa.Column("edge_dst", sa.String(128), nullable=True))
    after = 0
    while True:
        rows = bind.execute(sa.text(
            "SELECT seq, kind, body FROM authority_ledger WHERE seq > :after AND row_key IS NULL "
            "AND kind IN ('grant', 'key', 'edge.add', 'edge.remove') ORDER BY seq LIMIT :n"),
            {"after": after, "n": BATCH}).fetchall()
        if not rows:
            break
        for seq, kind, body in rows:
            key, dst = _keys(kind, json.loads(body))
            if key is not None:
                bind.execute(sa.text("UPDATE authority_ledger SET row_key = :k, edge_dst = :d "
                                     "WHERE seq = :s"), {"k": key, "d": dst, "s": seq})
        after = rows[-1][0]
    names = {i["name"] for i in insp.get_indexes("authority_ledger")}
    if "ix_authority_ledger_row_key_seq" not in names:
        op.create_index("ix_authority_ledger_row_key_seq", "authority_ledger", ["row_key", "seq"])
    if "ix_authority_ledger_edge_dst_seq" not in names:
        op.create_index("ix_authority_ledger_edge_dst_seq", "authority_ledger", ["edge_dst", "seq"])


def downgrade() -> None:
    op.drop_index("ix_authority_ledger_edge_dst_seq", table_name="authority_ledger")
    op.drop_index("ix_authority_ledger_row_key_seq", table_name="authority_ledger")
    op.drop_column("authority_ledger", "edge_dst")
    op.drop_column("authority_ledger", "row_key")
