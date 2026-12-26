"""Add multimedia validation metadata columns to evidence table.

Additive migration only: adds nullable `evidence_category`, `detected_format`,
and `validation_status` columns plus an index on `evidence_category`. Existing
Module 3.3 evidence records remain intact and untouched.

Revision ID: 20261226_0004
Revises: 20261226_0003
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0004"
down_revision: str | Sequence[str] | None = "20261226_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add nullable multimedia classification columns to `evidence`."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("evidence")}

    if "evidence_category" not in existing_cols:
        op.add_column(
            "evidence",
            sa.Column("evidence_category", sa.String(length=32), nullable=True),
        )
    if "detected_format" not in existing_cols:
        op.add_column(
            "evidence",
            sa.Column("detected_format", sa.String(length=64), nullable=True),
        )
    if "validation_status" not in existing_cols:
        op.add_column(
            "evidence",
            sa.Column("validation_status", sa.String(length=64), nullable=True),
        )

    existing_indexes = {idx["name"] for idx in inspector.get_indexes("evidence")}
    if "ix_evidence_evidence_category" not in existing_indexes:
        op.create_index(
            "ix_evidence_evidence_category",
            "evidence",
            ["evidence_category"],
            unique=False,
        )


def downgrade() -> None:
    """Remove only the additive multimedia metadata columns if rolling back."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("evidence")}
    existing_cols = {col["name"] for col in inspector.get_columns("evidence")}

    if "ix_evidence_evidence_category" in existing_indexes:
        op.drop_index("ix_evidence_evidence_category", table_name="evidence")
    if "validation_status" in existing_cols:
        op.drop_column("evidence", "validation_status")
    if "detected_format" in existing_cols:
        op.drop_column("evidence", "detected_format")
    if "evidence_category" in existing_cols:
        op.drop_column("evidence", "evidence_category")
