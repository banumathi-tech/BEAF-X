"""Create evidence table for BEAF-X Phase 3 Module 3.3.

Additive migration only: creates the `evidence` table to store registration
metadata and server-computed SHA-256 hashes. Uploaded plaintext files are not
persisted by this module. Does not alter or drop existing tables (`roles`,
`users`, `role_assignment_logs`, `cases`, `case_assignments`).

Revision ID: 20261226_0003
Revises: 20261226_0002
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0003"
down_revision: str | Sequence[str] | None = "20261226_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the `evidence` table, constraints, and indexes."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "evidence" in inspector.get_table_names():
        return

    op.create_table(
        "evidence",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("evidence_number", sa.String(length=64), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("original_filename", sa.String(length=255), nullable=False),
        sa.Column("file_extension", sa.String(length=32), nullable=False),
        sa.Column("mime_type", sa.String(length=128), nullable=False),
        sa.Column("file_size", sa.BigInteger(), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("registered_by", sa.Integer(), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            nullable=False,
            server_default="REGISTERED",
        ),
        sa.CheckConstraint("file_size > 0", name="ck_evidence_positive_size"),
        sa.CheckConstraint("length(sha256_hash) = 64", name="ck_evidence_sha256_length"),
        sa.CheckConstraint("status IN ('REGISTERED')", name="ck_evidence_valid_status"),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["registered_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_evidence_evidence_number", "evidence", ["evidence_number"], unique=True)
    op.create_index("ix_evidence_case_id", "evidence", ["case_id"], unique=False)
    op.create_index("ix_evidence_sha256_hash", "evidence", ["sha256_hash"], unique=False)
    op.create_index("ix_evidence_registered_by", "evidence", ["registered_by"], unique=False)
    op.create_index("ix_evidence_registered_at", "evidence", ["registered_at"], unique=False)
    op.create_index("ix_evidence_status", "evidence", ["status"], unique=False)


def downgrade() -> None:
    """Remove only the `evidence` table if explicitly rolling back Module 3.3."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "evidence" not in inspector.get_table_names():
        return

    op.drop_index("ix_evidence_status", table_name="evidence")
    op.drop_index("ix_evidence_registered_at", table_name="evidence")
    op.drop_index("ix_evidence_registered_by", table_name="evidence")
    op.drop_index("ix_evidence_sha256_hash", table_name="evidence")
    op.drop_index("ix_evidence_case_id", table_name="evidence")
    op.drop_index("ix_evidence_evidence_number", table_name="evidence")
    op.drop_table("evidence")
