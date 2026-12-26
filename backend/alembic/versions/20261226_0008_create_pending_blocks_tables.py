"""Create pending block staging tables for 3-of-4 PoA endorsement (Phase 3.6.3).

Additive migration (Option A): leaves migration 20261226_0007, its CHECK
constraints, and its PostgreSQL append-only triggers completely untouched.
Staging tables collect distinct active validator endorsements until quorum is
met, at which point an immutable `ledger_blocks` row and its `block_endorsements`
rows are inserted atomically in a single transaction.

Revision ID: 20261226_0008
Revises: 20261226_0007
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0008"
down_revision: str | Sequence[str] | None = "20261226_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create `pending_ledger_blocks` and `pending_block_endorsements`."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "pending_ledger_blocks" not in existing_tables:
        op.create_table(
            "pending_ledger_blocks",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("block_index", sa.Integer(), nullable=False),
            sa.Column("previous_block_hash", sa.String(length=64), nullable=False),
            sa.Column("events_root_hash", sa.String(length=64), nullable=False),
            sa.Column("block_hash", sa.String(length=64), nullable=False),
            sa.Column("proposer_validator_id", sa.String(length=64), nullable=False),
            sa.Column(
                "quorum_required",
                sa.Integer(),
                nullable=False,
                server_default="3",
            ),
            sa.Column(
                "endorsement_count",
                sa.Integer(),
                nullable=False,
                server_default="0",
            ),
            sa.Column(
                "status",
                sa.String(length=20),
                nullable=False,
                server_default="PENDING",
            ),
            sa.Column("committed_block_id", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("committed_at", sa.DateTime(timezone=True), nullable=True),
            sa.CheckConstraint(
                "block_index >= 0",
                name="ck_pending_ledger_blocks_non_negative_index",
            ),
            sa.CheckConstraint(
                "length(previous_block_hash) = 64",
                name="ck_pending_ledger_blocks_prev_hash_length",
            ),
            sa.CheckConstraint(
                "length(events_root_hash) = 64",
                name="ck_pending_ledger_blocks_root_hash_length",
            ),
            sa.CheckConstraint(
                "length(block_hash) = 64",
                name="ck_pending_ledger_blocks_hash_length",
            ),
            sa.CheckConstraint(
                "quorum_required >= 1",
                name="ck_pending_ledger_blocks_quorum_positive",
            ),
            sa.CheckConstraint(
                "endorsement_count >= 0",
                name="ck_pending_ledger_blocks_endorsement_non_negative",
            ),
            sa.CheckConstraint(
                "status IN ('PENDING', 'COMMITTED')",
                name="ck_pending_ledger_blocks_valid_status",
            ),
            sa.CheckConstraint(
                "(status = 'PENDING' AND committed_block_id IS NULL AND committed_at IS NULL) "
                "OR (status = 'COMMITTED' AND committed_block_id IS NOT NULL "
                "AND committed_at IS NOT NULL AND endorsement_count >= quorum_required)",
                name="ck_pending_ledger_blocks_commit_consistency",
            ),
            sa.ForeignKeyConstraint(
                ["proposer_validator_id"],
                ["ledger_validators.validator_id"],
                ondelete="RESTRICT",
            ),
            sa.ForeignKeyConstraint(
                ["committed_block_id"],
                ["ledger_blocks.id"],
                ondelete="RESTRICT",
            ),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("committed_block_id"),
        )
        op.create_index(
            "ix_pending_ledger_blocks_block_index",
            "pending_ledger_blocks",
            ["block_index"],
            unique=True,
        )
        op.create_index(
            "ix_pending_ledger_blocks_block_hash",
            "pending_ledger_blocks",
            ["block_hash"],
            unique=True,
        )
        op.create_index(
            "ix_pending_ledger_blocks_proposer_validator_id",
            "pending_ledger_blocks",
            ["proposer_validator_id"],
            unique=False,
        )
        op.create_index(
            "ix_pending_ledger_blocks_status",
            "pending_ledger_blocks",
            ["status"],
            unique=False,
        )
        op.create_index(
            "ix_pending_ledger_blocks_created_at",
            "pending_ledger_blocks",
            ["created_at"],
            unique=False,
        )

    if "pending_block_endorsements" not in existing_tables:
        op.create_table(
            "pending_block_endorsements",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("pending_block_id", sa.Integer(), nullable=False),
            sa.Column("validator_id", sa.String(length=64), nullable=False),
            sa.Column("block_hash", sa.String(length=64), nullable=False),
            sa.Column("signature_b64", sa.String(length=128), nullable=False),
            sa.Column("signed_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "length(block_hash) = 64",
                name="ck_pending_block_endorsements_hash_length",
            ),
            sa.ForeignKeyConstraint(
                ["pending_block_id"],
                ["pending_ledger_blocks.id"],
                ondelete="RESTRICT",
            ),
            sa.ForeignKeyConstraint(
                ["validator_id"],
                ["ledger_validators.validator_id"],
                ondelete="RESTRICT",
            ),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "pending_block_id",
                "validator_id",
                name="uq_pending_block_endorsements_block_validator",
            ),
        )
        op.create_index(
            "ix_pending_block_endorsements_pending_block_id",
            "pending_block_endorsements",
            ["pending_block_id"],
            unique=False,
        )
        op.create_index(
            "ix_pending_block_endorsements_validator_id",
            "pending_block_endorsements",
            ["validator_id"],
            unique=False,
        )
        op.create_index(
            "ix_pending_block_endorsements_block_hash",
            "pending_block_endorsements",
            ["block_hash"],
            unique=False,
        )


def downgrade() -> None:
    """Remove only the Phase 3.6.3 staging tables."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "pending_block_endorsements" in existing_tables:
        op.drop_table("pending_block_endorsements")
    if "pending_ledger_blocks" in existing_tables:
        op.drop_table("pending_ledger_blocks")
