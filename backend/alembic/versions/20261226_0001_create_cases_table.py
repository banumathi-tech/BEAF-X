"""Create cases table for BEAF-X Phase 3 Module 3.1.

Additive migration only: creates the `cases` table without modifying,
renaming, or dropping existing Phase 1 / Phase 2 tables (`roles`, `users`,
`role_assignment_logs`).

Revision ID: 20261226_0001
Revises: None
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the `cases` table and its indexes."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "cases" in inspector.get_table_names():
        return

    op.create_table(
        "cases",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("case_number", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.String(length=20),
            nullable=False,
            server_default="OPEN",
        ),
        sa.Column("created_by", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('OPEN', 'CLOSED', 'ARCHIVED')",
            name="ck_cases_valid_status",
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_cases_case_number", "cases", ["case_number"], unique=True)
    op.create_index("ix_cases_status", "cases", ["status"], unique=False)
    op.create_index("ix_cases_created_by", "cases", ["created_by"], unique=False)


def downgrade() -> None:
    """Remove only the `cases` table if explicitly rolling back Module 3.1."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "cases" not in inspector.get_table_names():
        return

    op.drop_index("ix_cases_created_by", table_name="cases")
    op.drop_index("ix_cases_status", table_name="cases")
    op.drop_index("ix_cases_case_number", table_name="cases")
    op.drop_table("cases")
