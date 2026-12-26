"""Add IPFS ciphertext storage metadata columns to evidence table.

Additive migration only: adds nullable IPFS tracking columns, indexes, and
`ck_evidence_valid_storage_status` check constraint so existing evidence
records remain intact. Does not alter migrations 0001-0005.

Revision ID: 20261226_0006
Revises: 20261226_0005
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0006"
down_revision: str | Sequence[str] | None = "20261226_0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add nullable IPFS metadata columns, indexes, and status constraint to `evidence`."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("evidence")}

    columns = (
        ("ipfs_cid", sa.String(length=128)),
        ("ipfs_provider", sa.String(length=32)),
        ("storage_status", sa.String(length=32)),
        ("ipfs_pinned", sa.Boolean()),
        ("ipfs_uploaded_at", sa.DateTime(timezone=True)),
        ("ipfs_last_error", sa.String(length=255)),
    )
    for col_name, col_type in columns:
        if col_name not in existing_cols:
            op.add_column("evidence", sa.Column(col_name, col_type, nullable=True))

    existing_indexes = {idx["name"] for idx in inspector.get_indexes("evidence")}
    if "ix_evidence_ipfs_cid" not in existing_indexes:
        op.create_index("ix_evidence_ipfs_cid", "evidence", ["ipfs_cid"], unique=False)
    if "ix_evidence_storage_status" not in existing_indexes:
        op.create_index(
            "ix_evidence_storage_status", "evidence", ["storage_status"], unique=False
        )

    # SQLite cannot add CHECK constraints via ALTER TABLE; apply on PostgreSQL.
    if bind.dialect.name != "sqlite":
        existing_checks = {
            ck["name"] for ck in inspector.get_check_constraints("evidence")
        }
        if "ck_evidence_valid_storage_status" not in existing_checks:
            op.create_check_constraint(
                "ck_evidence_valid_storage_status",
                "evidence",
                "storage_status IS NULL OR storage_status IN ('LOCAL_ONLY', 'IPFS_PINNED', 'IPFS_FAILED')",
            )


def downgrade() -> None:
    """Remove only the additive Phase 3.5 IPFS metadata columns."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("evidence")}
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("evidence")}

    if bind.dialect.name != "sqlite":
        existing_checks = {
            ck["name"] for ck in inspector.get_check_constraints("evidence")
        }
        if "ck_evidence_valid_storage_status" in existing_checks:
            op.drop_constraint(
                "ck_evidence_valid_storage_status", "evidence", type_="check"
            )

    if "ix_evidence_storage_status" in existing_indexes:
        op.drop_index("ix_evidence_storage_status", table_name="evidence")
    if "ix_evidence_ipfs_cid" in existing_indexes:
        op.drop_index("ix_evidence_ipfs_cid", table_name="evidence")

    for col_name in (
        "ipfs_last_error",
        "ipfs_uploaded_at",
        "ipfs_pinned",
        "storage_status",
        "ipfs_provider",
        "ipfs_cid",
    ):
        if col_name in existing_cols:
            op.drop_column("evidence", col_name)
