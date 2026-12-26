"""Automated tests for BEAF-X Phase 3.6.2 blockchain ledger database foundation."""

from datetime import datetime, timezone
from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.ledger import (
    GENESIS_PREVIOUS_HASH,
    canonical_json_str,
    compute_event_hash,
    compute_events_root_hash,
    generate_validator_keypairs,
    load_ed25519_private_key_pem,
    sha256_hex,
    sign_hash,
)
from app.core.security import hash_password
from app.db.base import Base
from app.models.case import Case
from app.models.custody import (
    BlockEndorsement,
    BlockStatus,
    CustodyEvent,
    CustodyEventType,
    LedgerBlock,
    LedgerValidator,
    ValidatorStatus,
)
from app.models.evidence import Evidence
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _seed_ledger_context(db_session: Session):
    """Create 1 admin, 1 investigator, 1 case, 1 evidence record, and 4 validators."""
    admin_role = db_session.scalars(select(Role).where(Role.name == RoleEnum.ADMIN.value)).one()
    inv_role = db_session.scalars(select(Role).where(Role.name == RoleEnum.INVESTIGATOR.value)).one()

    admin = User(
        username="ledger_admin",
        email="ladmin@example.com",
        password_hash=hash_password("StrongPass!123"),
        role_id=admin_role.id,
        is_active=True,
    )
    inv = User(
        username="ledger_inv",
        email="linv@example.com",
        password_hash=hash_password("StrongPass!123"),
        role_id=inv_role.id,
        is_active=True,
    )
    db_session.add_all([admin, inv])
    db_session.flush()

    case = Case(
        case_number="CASE-LEDGER-001",
        title="PoA Ledger Test Case",
        status="OPEN",
        created_by=inv.id,
    )
    db_session.add(case)
    db_session.flush()

    ev = Evidence(
        evidence_number="EVD-20261226-LEDGER001",
        case_id=case.id,
        original_filename="artifact.pdf",
        file_extension=".pdf",
        mime_type="application/pdf",
        file_size=512,
        sha256_hash="a" * 64,
        registered_by=inv.id,
        status="REGISTERED",
    )
    db_session.add(ev)
    db_session.flush()

    keypairs = generate_validator_keypairs(
        ["validator-1", "validator-2", "validator-3", "validator-4"]
    )
    validators = []
    for kp in keypairs:
        val = LedgerValidator(
            validator_id=kp.validator_id,
            display_name=f"Node {kp.validator_id}",
            public_key_b64=kp.public_key_b64,
            key_fingerprint=kp.key_fingerprint,
            status=ValidatorStatus.ACTIVE.value,
            added_by=admin.id,
        )
        validators.append(val)
    db_session.add_all(validators)
    db_session.commit()
    return admin, inv, case, ev, validators, keypairs


def _build_committed_block(
    db_session: Session,
    *,
    block_index: int,
    prev_hash: str,
    event_hashes: list[str],
    proposer: LedgerValidator,
    validators: list[LedgerValidator],
    keypairs: list,
    endorse_count: int = 3,
) -> LedgerBlock:
    root_hash = compute_events_root_hash(event_hashes)
    block_hash = sha256_hex(f"{block_index}:{prev_hash}:{root_hash}".encode("ascii"))
    block = LedgerBlock(
        block_index=block_index,
        previous_block_hash=prev_hash,
        events_root_hash=root_hash,
        block_hash=block_hash,
        proposer_validator_id=proposer.validator_id,
        quorum_required=3,
        endorsement_count=endorse_count,
        status=BlockStatus.COMMITTED.value,
    )
    db_session.add(block)
    db_session.flush()

    for idx in range(endorse_count):
        priv = load_ed25519_private_key_pem(keypairs[idx].private_key_pem)
        db_session.add(
            BlockEndorsement(
                block_id=block.id,
                validator_id=validators[idx].validator_id,
                block_hash=block_hash,
                signature_b64=sign_hash(priv, block_hash),
            )
        )
    db_session.flush()
    return block


def test_model_creation_and_relationships_with_four_validators_and_quorum_three(db_session: Session):
    """Create 4 validators, quorum-3 committed block, endorsements, and linked custody event."""
    _, inv, case, ev, validators, keypairs = _seed_ledger_context(db_session)

    payload = {
        "sequence_number": 1,
        "event_type": CustodyEventType.EVIDENCE_REGISTERED.value,
        "case_id": case.id,
        "evidence_id": ev.id,
        "actor_id": inv.id,
        "actor_role": "INVESTIGATOR",
        "evidence_sha256": ev.sha256_hash,
        "previous_event_hash": GENESIS_PREVIOUS_HASH,
    }
    ev_hash = compute_event_hash(payload)
    block = _build_committed_block(
        db_session,
        block_index=0,
        prev_hash=GENESIS_PREVIOUS_HASH,
        event_hashes=[ev_hash],
        proposer=validators[0],
        validators=validators,
        keypairs=keypairs,
        endorse_count=3,
    )
    custody = CustodyEvent(
        sequence_number=1,
        event_id=str(uuid.uuid4()),
        case_id=case.id,
        evidence_id=ev.id,
        block_id=block.id,
        event_type=CustodyEventType.EVIDENCE_REGISTERED.value,
        actor_id=inv.id,
        actor_role="INVESTIGATOR",
        evidence_sha256=ev.sha256_hash,
        previous_event_hash=GENESIS_PREVIOUS_HASH,
        event_hash=ev_hash,
        payload_canonical_json=canonical_json_str(payload),
    )
    db_session.add(custody)
    db_session.commit()

    db_session.refresh(block)
    assert block.proposer.validator_id == "validator-1"
    assert len(block.endorsements) == 3
    assert len(block.events) == 1
    assert block.events[0].actor.id == inv.id
    assert block.events[0].evidence.id == ev.id
    assert block.events[0].case.id == case.id


def test_duplicate_validator_endorsement_rejected(db_session: Session):
    """A validator cannot endorse the exact same block more than once."""
    _, _, _, _, validators, keypairs = _seed_ledger_context(db_session)
    block = _build_committed_block(
        db_session,
        block_index=0,
        prev_hash=GENESIS_PREVIOUS_HASH,
        event_hashes=[],
        proposer=validators[0],
        validators=validators,
        keypairs=keypairs,
        endorse_count=3,
    )
    db_session.commit()

    priv0 = load_ed25519_private_key_pem(keypairs[0].private_key_pem)
    db_session.add(
        BlockEndorsement(
            block_id=block.id,
            validator_id=validators[0].validator_id,
            block_hash=block.block_hash,
            signature_b64=sign_hash(priv0, block.block_hash),
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_global_event_sequence_uniqueness_and_ordering(db_session: Session):
    """Global sequence_number must be unique and monotonically queryable."""
    _, inv, case, ev, validators, keypairs = _seed_ledger_context(db_session)
    h1 = sha256_hex(b"ev-1")
    h2 = sha256_hex(b"ev-2")
    block = _build_committed_block(
        db_session,
        block_index=0,
        prev_hash=GENESIS_PREVIOUS_HASH,
        event_hashes=[h1, h2],
        proposer=validators[0],
        validators=validators,
        keypairs=keypairs,
    )
    e1 = CustodyEvent(
        sequence_number=1,
        event_id=str(uuid.uuid4()),
        case_id=case.id,
        evidence_id=ev.id,
        block_id=block.id,
        event_type=CustodyEventType.EVIDENCE_REGISTERED.value,
        actor_id=inv.id,
        actor_role="INVESTIGATOR",
        previous_event_hash=GENESIS_PREVIOUS_HASH,
        event_hash=h1,
        payload_canonical_json="{}",
    )
    e2 = CustodyEvent(
        sequence_number=2,
        event_id=str(uuid.uuid4()),
        case_id=case.id,
        evidence_id=ev.id,
        block_id=block.id,
        event_type=CustodyEventType.EVIDENCE_ENCRYPTED.value,
        actor_id=inv.id,
        actor_role="INVESTIGATOR",
        previous_event_hash=h1,
        event_hash=h2,
        payload_canonical_json="{}",
    )
    db_session.add_all([e1, e2])
    db_session.commit()

    ordered = db_session.scalars(
        select(CustodyEvent.sequence_number).order_by(CustodyEvent.sequence_number.asc())
    ).all()
    assert ordered == [1, 2]

    # Duplicate global sequence number fails cleanly.
    dup = CustodyEvent(
        sequence_number=2,
        event_id=str(uuid.uuid4()),
        case_id=case.id,
        evidence_id=ev.id,
        block_id=block.id,
        event_type=CustodyEventType.CUSTODY_NOTE_ADDED.value,
        actor_id=inv.id,
        actor_role="INVESTIGATOR",
        previous_event_hash=h2,
        event_hash=sha256_hex(b"ev-dup"),
        payload_canonical_json="{}",
    )
    db_session.add(dup)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_uniqueness_fk_and_check_constraints(db_session: Session):
    """Verify unique validator keys, quorum check, and foreign-key enforcement."""
    _, inv, case, ev, validators, keypairs = _seed_ledger_context(db_session)

    # Duplicate validator_id rejected.
    db_session.add(
        LedgerValidator(
            validator_id="validator-1",
            display_name="Dup",
            public_key_b64="A" * 44,
            key_fingerprint="b" * 64,
            status=ValidatorStatus.ACTIVE.value,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # COMMITTED block with endorsement_count < quorum_required (2 < 3) rejected.
    db_session.add(
        LedgerBlock(
            block_index=0,
            previous_block_hash=GENESIS_PREVIOUS_HASH,
            events_root_hash="c" * 64,
            block_hash="d" * 64,
            proposer_validator_id="validator-1",
            quorum_required=3,
            endorsement_count=2,
            status=BlockStatus.COMMITTED.value,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Unknown proposer_validator_id FK rejected.
    db_session.add(
        LedgerBlock(
            block_index=0,
            previous_block_hash=GENESIS_PREVIOUS_HASH,
            events_root_hash="c" * 64,
            block_hash="e" * 64,
            proposer_validator_id="unknown-validator",
            quorum_required=3,
            endorsement_count=3,
            status=BlockStatus.COMMITTED.value,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # RETIRED validator without retired_at rejected.
    db_session.add(
        LedgerValidator(
            validator_id="validator-5",
            display_name="Bad Retire",
            public_key_b64="B" * 44,
            key_fingerprint="f" * 64,
            status=ValidatorStatus.RETIRED.value,
            retired_at=None,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_append_only_restrictions_block_updates_and_deletes(db_session: Session):
    """LedgerBlock, BlockEndorsement, and CustodyEvent reject ORM updates and deletes."""
    _, inv, case, ev, validators, keypairs = _seed_ledger_context(db_session)
    ev_hash = sha256_hex(b"immutable-event")
    block = _build_committed_block(
        db_session,
        block_index=0,
        prev_hash=GENESIS_PREVIOUS_HASH,
        event_hashes=[ev_hash],
        proposer=validators[0],
        validators=validators,
        keypairs=keypairs,
    )
    custody = CustodyEvent(
        sequence_number=1,
        event_id=str(uuid.uuid4()),
        case_id=case.id,
        evidence_id=ev.id,
        block_id=block.id,
        event_type=CustodyEventType.EVIDENCE_REGISTERED.value,
        actor_id=inv.id,
        actor_role="INVESTIGATOR",
        previous_event_hash=GENESIS_PREVIOUS_HASH,
        event_hash=ev_hash,
        payload_canonical_json="{}",
    )
    db_session.add(custody)
    db_session.commit()

    endorsement = block.endorsements[0]

    # Updating immutable rows must raise ValueError.
    custody.metadata_note = "tampered"
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()

    block.endorsement_count = 4
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()

    endorsement.signature_b64 = "tampered"
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()

    # Deleting immutable rows must raise ValueError.
    db_session.delete(custody)
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()

    db_session.delete(endorsement)
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()

    db_session.delete(block)
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()


def test_ledger_models_never_store_private_keys_or_evidence_secrets():
    """Ensure no forbidden secret/PII columns exist on any ledger ORM model."""
    forbidden_substrings = (
        "private_key",
        "password",
        "jwt",
        "token",
        "dek",
        "kek",
        "filename",
        "storage_path",
        "plaintext",
    )
    for model in (LedgerValidator, LedgerBlock, BlockEndorsement, CustodyEvent):
        for col_name in model.__table__.columns.keys():
            for bad in forbidden_substrings:
                assert bad not in col_name.lower(), (
                    f"Forbidden column {col_name!r} found on {model.__tablename__}"
                )


def test_alembic_migration_chain_to_0007():
    """Verify Alembic cleanly migrates 0001 -> 0007 and preserves all tables."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    try:
        phase2_tables = [
            Base.metadata.tables[name]
            for name in ("roles", "users", "role_assignment_logs")
        ]
        Base.metadata.create_all(bind=engine, tables=phase2_tables)

        alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

        with engine.connect() as connection:
            alembic_cfg.attributes["connection"] = connection
            command.upgrade(alembic_cfg, "head")
            connection.commit()

        insp = inspect(engine)
        tables = set(insp.get_table_names())
        assert {
            "ledger_validators",
            "ledger_blocks",
            "block_endorsements",
            "custody_events",
        }.issubset(tables)

        assert "uq_block_endorsements_block_validator" in {
            uq["name"] for uq in insp.get_unique_constraints("block_endorsements")
        }
        assert "ix_custody_events_sequence_number" in {
            idx["name"] for idx in insp.get_indexes("custody_events")
        }
    finally:
        engine.dispose()
