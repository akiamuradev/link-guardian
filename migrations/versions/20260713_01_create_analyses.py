"""Create analyses table."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20260713_01"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the initial analysis history schema."""

    op.create_table(
        "analyses",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("submitted_url", sa.Text(), nullable=False),
        sa.Column("final_url", sa.Text(), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("redirect_chain", sa.JSON(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_analyses_checked_at", "analyses", ["checked_at"])


def downgrade() -> None:
    """Remove the analysis history schema."""

    op.drop_index("ix_analyses_checked_at", table_name="analyses")
    op.drop_table("analyses")
