"""Add AES-256-GCM envelope encryption metadata columns to evidence table.

Additive migration only: adds nullable encryption metadata columns and
constraints so any pre-Phase-3.4 evidence records remain completely intact.
Plaintext DEKs and the master KEK are NEVER stored in the database.

Revision ID: 20261226_0005
Revises: 20261226_0004
Create Date: 2026-12-26
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "20261226_0005"
down_revision: str | Sequence[str] | None = "20261226_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add nullable AES-256-GCM envelope encryption columns to `evidence`."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("evidence")}

    columns = (
        ("encryption_algorithm", sa.String(length=32)),
        ("encryption_nonce", sa.String(length=64)),
        ("authentication_tag", sa.String(length=64)),
        ("wrapped_dek", sa.String(length=255)),
        ("dek_wrapping_nonce", sa.String(length=64)),
        ("key_version", sa.String(length=32)),
        ("encrypted_storage_path", sa.String(length=255)),
        ("ciphertext_size", sa.BigInteger()),
    )
    for col_name, col_type in columns:
        if col_name not in existing_cols:
            op.add_column("evidence", sa.Column(col_name, col_type, nullable=True))

    existing_indexes = {idx["name"] for idx in inspector.get_indexes("evidence")}
    if "uq_evidence_encrypted_storage_path" not in existing_indexes:
        op.create_index(
            "uq_evidence_encrypted_storage_path",
            "evidence",
            ["encrypted_storage_path"],
            unique=True,
        )

    # SQLite cannot add CHECK constraints via ALTER TABLE; apply on PostgreSQL.
    if bind.dialect.name != "sqlite":
        existing_checks = {
            ck["name"] for ck in inspector.get_check_constraints("evidence")
        }
        if "ck_evidence_positive_ciphertext_size" not in existing_checks:
            op.create_check_constraint(
                "ck_evidence_positive_ciphertext_size",
                "evidence",
                "ciphertext_size IS NULL OR ciphertext_size > 0",
            )
        if "ck_evidence_valid_encryption_algorithm" not in existing_checks:
            op.create_check_constraint(
                "ck_evidence_valid_encryption_algorithm",
                "evidence",
                "encryption_algorithm IS NULL OR encryption_algorithm = 'AES-256-GCM'",
            )


def downgrade() -> None:
    """Remove only the additive Phase 3.4 encryption metadata columns."""
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_cols = {col["name"] for col in inspector.get_columns("evidence")}
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("evidence")}

    if bind.dialect.name != "sqlite":
        existing_checks = {
            ck["name"] for ck in inspector.get_check_constraints("evidence")
        }
        if "ck_evidence_valid_encryption_algorithm" in existing_checks:
            op.drop_constraint(
                "ck_evidence_valid_encryption_algorithm", "evidence", type_="check"
            )
        if "ck_evidence_positive_ciphertext_size" in existing_checks:
            op.drop_constraint(
                "ck_evidence_positive_ciphertext_size", "evidence", type_="check"
            )

    if "uq_evidence_encrypted_storage_path" in existing_indexes:
        op.drop_index("uq_evidence_encrypted_storage_path", table_name="evidence")

    for col_name in (
        "ciphertext_size",
        "encrypted_storage_path",
        "key_version",
        "dek_wrapping_nonce",
        "wrapped_dek",
        "authentication_tag",
        "encryption_nonce",
        "encryption_algorithm",
    ):
        if col_name in existing_cols:
            op.drop_column("evidence", col_name)
