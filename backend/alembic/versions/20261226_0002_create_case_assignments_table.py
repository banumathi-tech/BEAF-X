"""Create case_assignments table for BEAF-X Phase 3 Module 3.2.

Additive migration only: creates `case_assignments` with a partial unique
index enforcing at most one ACTIVE assignment per case. Does not modify,
rename, or drop existing tables (`roles`, `users`, `role_assignment_logs`,
`cases`).

Revision ID: 20261226_0002
Revises: 20261226_0001
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0002"
down_revision: str | Sequence[str] | None = "20261226_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the `case_assignments` table, indexes, and partial unique constraint."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "case_assignments" in inspector.get_table_names():
        return

    op.create_table(
        "case_assignments",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("investigator_id", sa.Integer(), nullable=False),
        sa.Column("assigned_by", sa.Integer(), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "status",
            sa.String(length=20),
            nullable=False,
            server_default="ACTIVE",
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'REVOKED')",
            name="ck_case_assignments_valid_status",
        ),
        sa.CheckConstraint(
            "(status = 'ACTIVE' AND revoked_at IS NULL AND revoked_by IS NULL) "
            "OR (status = 'REVOKED' AND revoked_at IS NOT NULL AND revoked_by IS NOT NULL)",
            name="ck_case_assignments_revocation_consistency",
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["investigator_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["assigned_by"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["revoked_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_case_assignments_case_id", "case_assignments", ["case_id"], unique=False)
    op.create_index(
        "ix_case_assignments_investigator_id",
        "case_assignments",
        ["investigator_id"],
        unique=False,
    )
    op.create_index(
        "ix_case_assignments_assigned_by",
        "case_assignments",
        ["assigned_by"],
        unique=False,
    )
    op.create_index(
        "ix_case_assignments_assigned_at",
        "case_assignments",
        ["assigned_at"],
        unique=False,
    )
    op.create_index("ix_case_assignments_status", "case_assignments", ["status"], unique=False)
    op.create_index(
        "uq_case_assignments_one_active_per_case",
        "case_assignments",
        ["case_id"],
        unique=True,
        postgresql_where=sa.text("status = 'ACTIVE'"),
        sqlite_where=sa.text("status = 'ACTIVE'"),
    )


def downgrade() -> None:
    """Remove only the `case_assignments` table if explicitly rolling back Module 3.2."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "case_assignments" not in inspector.get_table_names():
        return

    op.drop_index("uq_case_assignments_one_active_per_case", table_name="case_assignments")
    op.drop_index("ix_case_assignments_status", table_name="case_assignments")
    op.drop_index("ix_case_assignments_assigned_at", table_name="case_assignments")
    op.drop_index("ix_case_assignments_assigned_by", table_name="case_assignments")
    op.drop_index("ix_case_assignments_investigator_id", table_name="case_assignments")
    op.drop_index("ix_case_assignments_case_id", table_name="case_assignments")
    op.drop_table("case_assignments")
