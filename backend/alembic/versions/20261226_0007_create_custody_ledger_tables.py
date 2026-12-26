"""Create blockchain custody ledger foundation tables (Phase 3.6.2).

Additive migration only: creates `ledger_validators`, `ledger_blocks`,
`block_endorsements`, and `custody_events` with strict uniqueness, foreign-key,
quorum, and append-only constraints. Does not alter migrations 0001-0006 or
touch any existing records.

Revision ID: 20261226_0007
Revises: 20261226_0006
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0007"
down_revision: str | Sequence[str] | None = "20261226_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_EVENT_TYPES_SQL = (
    "'EVIDENCE_REGISTERED', 'EVIDENCE_ENCRYPTED', 'IPFS_PINNED', 'IPFS_SYNC_FAILED', "
    "'EVIDENCE_ACCESSED', 'EVIDENCE_DOWNLOADED', 'EVIDENCE_INTEGRITY_VERIFIED', "
    "'CASE_ASSIGNED', 'CASE_REVOKED', 'CUSTODY_NOTE_ADDED'"
)

_IMMUTABLE_TABLES = ("ledger_blocks", "block_endorsements", "custody_events")


def upgrade() -> None:
    """Create the four Phase 3.6.2 custody ledger tables and immutability triggers."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "ledger_validators" not in existing_tables:
        op.create_table(
            "ledger_validators",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("validator_id", sa.String(length=64), nullable=False),
            sa.Column("display_name", sa.String(length=120), nullable=False),
            sa.Column("public_key_b64", sa.String(length=128), nullable=False),
            sa.Column("key_fingerprint", sa.String(length=64), nullable=False),
            sa.Column(
                "status",
                sa.String(length=20),
                nullable=False,
                server_default="ACTIVE",
            ),
            sa.Column("added_by", sa.Integer(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
            sa.CheckConstraint(
                "status IN ('ACTIVE', 'RETIRED')",
                name="ck_ledger_validators_valid_status",
            ),
            sa.CheckConstraint(
                "(status = 'ACTIVE' AND retired_at IS NULL) "
                "OR (status = 'RETIRED' AND retired_at IS NOT NULL)",
                name="ck_ledger_validators_retirement_consistency",
            ),
            sa.CheckConstraint(
                "length(key_fingerprint) = 64",
                name="ck_ledger_validators_fingerprint_length",
            ),
            sa.ForeignKeyConstraint(["added_by"], ["users.id"], ondelete="RESTRICT"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("public_key_b64"),
        )
        op.create_index(
            "ix_ledger_validators_validator_id",
            "ledger_validators",
            ["validator_id"],
            unique=True,
        )
        op.create_index(
            "ix_ledger_validators_key_fingerprint",
            "ledger_validators",
            ["key_fingerprint"],
            unique=True,
        )
        op.create_index(
            "ix_ledger_validators_status",
            "ledger_validators",
            ["status"],
            unique=False,
        )
        op.create_index(
            "ix_ledger_validators_added_by",
            "ledger_validators",
            ["added_by"],
            unique=False,
        )

    if "ledger_blocks" not in existing_tables:
        op.create_table(
            "ledger_blocks",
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
            sa.Column("endorsement_count", sa.Integer(), nullable=False),
            sa.Column(
                "status",
                sa.String(length=20),
                nullable=False,
                server_default="COMMITTED",
            ),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "block_index >= 0",
                name="ck_ledger_blocks_non_negative_index",
            ),
            sa.CheckConstraint(
                "length(previous_block_hash) = 64",
                name="ck_ledger_blocks_prev_hash_length",
            ),
            sa.CheckConstraint(
                "length(events_root_hash) = 64",
                name="ck_ledger_blocks_root_hash_length",
            ),
            sa.CheckConstraint(
                "length(block_hash) = 64",
                name="ck_ledger_blocks_hash_length",
            ),
            sa.CheckConstraint(
                "quorum_required >= 1",
                name="ck_ledger_blocks_quorum_positive",
            ),
            sa.CheckConstraint(
                "endorsement_count >= 0",
                name="ck_ledger_blocks_endorsement_non_negative",
            ),
            sa.CheckConstraint(
                "status IN ('COMMITTED')",
                name="ck_ledger_blocks_valid_status",
            ),
            sa.CheckConstraint(
                "status != 'COMMITTED' OR endorsement_count >= quorum_required",
                name="ck_ledger_blocks_committed_requires_quorum",
            ),
            sa.ForeignKeyConstraint(
                ["proposer_validator_id"],
                ["ledger_validators.validator_id"],
                ondelete="RESTRICT",
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            "ix_ledger_blocks_block_index",
            "ledger_blocks",
            ["block_index"],
            unique=True,
        )
        op.create_index(
            "ix_ledger_blocks_block_hash",
            "ledger_blocks",
            ["block_hash"],
            unique=True,
        )
        op.create_index(
            "ix_ledger_blocks_proposer_validator_id",
            "ledger_blocks",
            ["proposer_validator_id"],
            unique=False,
        )
        op.create_index(
            "ix_ledger_blocks_status",
            "ledger_blocks",
            ["status"],
            unique=False,
        )
        op.create_index(
            "ix_ledger_blocks_created_at",
            "ledger_blocks",
            ["created_at"],
            unique=False,
        )

    if "block_endorsements" not in existing_tables:
        op.create_table(
            "block_endorsements",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("block_id", sa.Integer(), nullable=False),
            sa.Column("validator_id", sa.String(length=64), nullable=False),
            sa.Column("block_hash", sa.String(length=64), nullable=False),
            sa.Column("signature_b64", sa.String(length=128), nullable=False),
            sa.Column("signed_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "length(block_hash) = 64",
                name="ck_block_endorsements_hash_length",
            ),
            sa.ForeignKeyConstraint(
                ["block_id"], ["ledger_blocks.id"], ondelete="RESTRICT"
            ),
            sa.ForeignKeyConstraint(
                ["validator_id"],
                ["ledger_validators.validator_id"],
                ondelete="RESTRICT",
            ),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "block_id",
                "validator_id",
                name="uq_block_endorsements_block_validator",
            ),
        )
        op.create_index(
            "ix_block_endorsements_block_id",
            "block_endorsements",
            ["block_id"],
            unique=False,
        )
        op.create_index(
            "ix_block_endorsements_validator_id",
            "block_endorsements",
            ["validator_id"],
            unique=False,
        )
        op.create_index(
            "ix_block_endorsements_block_hash",
            "block_endorsements",
            ["block_hash"],
            unique=False,
        )

    if "custody_events" not in existing_tables:
        op.create_table(
            "custody_events",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("sequence_number", sa.BigInteger(), nullable=False),
            sa.Column("event_id", sa.String(length=64), nullable=False),
            sa.Column("case_id", sa.Integer(), nullable=False),
            sa.Column("evidence_id", sa.Integer(), nullable=True),
            sa.Column("block_id", sa.Integer(), nullable=False),
            sa.Column("event_type", sa.String(length=48), nullable=False),
            sa.Column("actor_id", sa.Integer(), nullable=False),
            sa.Column("actor_role", sa.String(length=32), nullable=False),
            sa.Column("evidence_sha256", sa.String(length=64), nullable=True),
            sa.Column("ipfs_cid", sa.String(length=128), nullable=True),
            sa.Column("previous_event_hash", sa.String(length=64), nullable=False),
            sa.Column("event_hash", sa.String(length=64), nullable=False),
            sa.Column("payload_canonical_json", sa.Text(), nullable=False),
            sa.Column("metadata_note", sa.String(length=255), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "sequence_number >= 1",
                name="ck_custody_events_positive_sequence",
            ),
            sa.CheckConstraint(
                f"event_type IN ({_EVENT_TYPES_SQL})",
                name="ck_custody_events_valid_type",
            ),
            sa.CheckConstraint(
                "evidence_sha256 IS NULL OR length(evidence_sha256) = 64",
                name="ck_custody_events_evidence_sha256_length",
            ),
            sa.CheckConstraint(
                "length(previous_event_hash) = 64",
                name="ck_custody_events_prev_hash_length",
            ),
            sa.CheckConstraint(
                "length(event_hash) = 64",
                name="ck_custody_events_hash_length",
            ),
            sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="RESTRICT"),
            sa.ForeignKeyConstraint(
                ["evidence_id"], ["evidence.id"], ondelete="RESTRICT"
            ),
            sa.ForeignKeyConstraint(
                ["block_id"], ["ledger_blocks.id"], ondelete="RESTRICT"
            ),
            sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="RESTRICT"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            "ix_custody_events_sequence_number",
            "custody_events",
            ["sequence_number"],
            unique=True,
        )
        op.create_index(
            "ix_custody_events_event_id",
            "custody_events",
            ["event_id"],
            unique=True,
        )
        op.create_index(
            "ix_custody_events_case_id",
            "custody_events",
            ["case_id"],
            unique=False,
        )
        op.create_index(
            "ix_custody_events_evidence_id",
            "custody_events",
            ["evidence_id"],
            unique=False,
        )
        op.create_index(
            "ix_custody_events_block_id",
            "custody_events",
            ["block_id"],
            unique=False,
        )
        op.create_index(
            "ix_custody_events_event_type",
            "custody_events",
            ["event_type"],
            unique=False,
        )
        op.create_index(
            "ix_custody_events_actor_id",
            "custody_events",
            ["actor_id"],
            unique=False,
        )
        op.create_index(
            "ix_custody_events_event_hash",
            "custody_events",
            ["event_hash"],
            unique=True,
        )
        op.create_index(
            "ix_custody_events_created_at",
            "custody_events",
            ["created_at"],
            unique=False,
        )

    # Enforce append-only immutability at the PostgreSQL database level as well.
    if bind.dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION beafx_prevent_ledger_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION '% records are append-only and cannot be modified or deleted', TG_TABLE_NAME;
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        for tbl in _IMMUTABLE_TABLES:
            op.execute(f"DROP TRIGGER IF EXISTS trg_{tbl}_immutable ON {tbl};")
            op.execute(
                f"""
                CREATE TRIGGER trg_{tbl}_immutable
                BEFORE UPDATE OR DELETE ON {tbl}
                FOR EACH ROW EXECUTE FUNCTION beafx_prevent_ledger_mutation();
                """
            )


def downgrade() -> None:
    """Remove only the Phase 3.6.2 ledger tables and triggers."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if bind.dialect.name == "postgresql":
        for tbl in _IMMUTABLE_TABLES:
            if tbl in existing_tables:
                op.execute(f"DROP TRIGGER IF EXISTS trg_{tbl}_immutable ON {tbl};")
        op.execute("DROP FUNCTION IF EXISTS beafx_prevent_ledger_mutation();")

    if "custody_events" in existing_tables:
        op.drop_table("custody_events")
    if "block_endorsements" in existing_tables:
        op.drop_table("block_endorsements")
    if "ledger_blocks" in existing_tables:
        op.drop_table("ledger_blocks")
    if "ledger_validators" in existing_tables:
        op.drop_table("ledger_validators")
