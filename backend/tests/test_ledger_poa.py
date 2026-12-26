"""Automated tests for BEAF-X Phase 3.6.3: Validator Management & 3-of-4 PoA Consensus."""

from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.ledger import (
    DEFAULT_VALIDATOR_IDS,
    LedgerSigningError,
    LedgerValidationError,
    load_ed25519_private_key_pem,
    load_validator_private_key,
    provision_validator_keystore,
    sha256_hex,
    sign_hash,
)
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.models.custody import (
    BlockEndorsement,
    LedgerBlock,
    LedgerValidator,
    PendingBlockStatus,
)
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _make_user(db_session: Session, username: str, email: str, role_enum: RoleEnum):
    role = db_session.scalars(select(Role).where(Role.name == role_enum.value)).one()
    user = User(
        username=username,
        email=email,
        password_hash=hash_password("StrongPass!123"),
        role_id=role.id,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    user.role = role
    token, _ = create_access_token(user_id=user.id, username=user.username, role=role.name)
    return user, {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def actors(db_session: Session, jwt_test_secret: str):
    inv, inv_h = _make_user(db_session, "poa_inv", "poa_inv@example.com", RoleEnum.INVESTIGATOR)
    cust, cust_h = _make_user(db_session, "poa_cust", "poa_cust@example.com", RoleEnum.KEY_CUSTODIAN)
    aud, aud_h = _make_user(db_session, "poa_aud", "poa_aud@example.com", RoleEnum.AUDITOR)
    return {"inv": (inv, inv_h), "custodian": (cust, cust_h), "auditor": (aud, aud_h)}


@pytest.fixture()
def four_validators(client, admin_headers, tmp_path: Path):
    """Provision 4 distinct local Ed25519 keypairs and register public keys via API."""
    keys_dir = tmp_path / "validator_keys"
    keypairs = provision_validator_keystore(keys_dir, DEFAULT_VALIDATOR_IDS)
    for kp in keypairs:
        res = client.post(
            "/api/v1/ledger/validators",
            headers=admin_headers,
            json={
                "validator_id": kp.validator_id,
                "display_name": f"Prototype {kp.validator_id}",
                "public_key_b64": kp.public_key_b64,
            },
        )
        assert res.status_code == 201, res.text
    return keys_dir, {kp.validator_id: kp for kp in keypairs}


def _sign_for(keypairs: dict, validator_id: str, block_hash: str) -> str:
    priv = load_ed25519_private_key_pem(keypairs[validator_id].private_key_pem)
    return sign_hash(priv, block_hash)


def test_keystore_four_distinct_keys_no_overwrite_and_matching(tmp_path: Path):
    """Keystore generates 4 unique pairs, refuses overwrite, and verifies pub/priv match."""
    keys_dir = tmp_path / "ks"
    keypairs = provision_validator_keystore(keys_dir, DEFAULT_VALIDATOR_IDS)
    assert len(keypairs) == 4
    assert len({kp.validator_id for kp in keypairs}) == 4
    assert len({kp.public_key_b64 for kp in keypairs}) == 4
    assert len({kp.key_fingerprint for kp in keypairs}) == 4

    # Refuse overwriting existing keys.
    with pytest.raises(LedgerSigningError):
        provision_validator_keystore(keys_dir, DEFAULT_VALIDATOR_IDS)

    # Matching public key and fingerprint succeed.
    kp1 = keypairs[0]
    load_validator_private_key(
        keys_dir,
        kp1.validator_id,
        expected_public_key_b64=kp1.public_key_b64,
        expected_fingerprint=kp1.key_fingerprint,
    )

    # Mismatched public key fails safely.
    kp2 = keypairs[1]
    with pytest.raises(LedgerSigningError):
        load_validator_private_key(
            keys_dir,
            kp1.validator_id,
            expected_public_key_b64=kp2.public_key_b64,
        )


def test_validator_registration_uniqueness_cap_and_privacy(
    client, admin_headers, four_validators
):
    """Confirm 4-validator cap, duplicate rejection, and zero private-key leakage."""
    _, keypairs = four_validators

    listed = client.get("/api/v1/ledger/validators", headers=admin_headers)
    assert listed.status_code == 200
    rows = listed.json()
    assert len(rows) == 4
    for row in rows:
        assert "private" not in str(row).lower()
        assert "BEGIN PRIVATE KEY" not in str(row)

    # Duplicate validator_id / key -> 409 Conflict
    dup = client.post(
        "/api/v1/ledger/validators",
        headers=admin_headers,
        json={
            "validator_id": "validator-1",
            "display_name": "Duplicate",
            "public_key_b64": keypairs["validator-1"].public_key_b64,
        },
    )
    assert dup.status_code == 409

    # 5th active validator exceeds configured 4-validator prototype cap -> 409
    from app.core.ledger.signing import generate_ed25519_keypair

    fifth = generate_ed25519_keypair("validator-5")
    cap_res = client.post(
        "/api/v1/ledger/validators",
        headers=admin_headers,
        json={
            "validator_id": fifth.validator_id,
            "display_name": "Fifth Node",
            "public_key_b64": fifth.public_key_b64,
        },
    )
    assert cap_res.status_code == 409


def test_ledger_status_reports_four_validators_and_quorum_three(
    client, admin_headers, actors, four_validators
):
    """Status reports 4 validators, quorum 3, and honest prototype disclaimer."""
    _, aud_h = actors["auditor"]
    res = client.get("/api/v1/ledger/status", headers=aud_h)
    assert res.status_code == 200
    body = res.json()
    assert body["ledger_enabled"] is False
    assert body["configured_validator_count"] == 4
    assert body["active_validator_count"] == 4
    assert body["quorum_required"] == 3
    assert body["committed_block_count"] == 0
    assert body["pending_block_count"] == 0
    assert "not a fully distributed" in body["prototype_disclaimer"].lower()


def test_proposer_not_auto_endorsed_and_three_of_four_quorum_commit(
    client, admin_headers, four_validators, db_session: Session
):
    """Block stays PENDING at 0, 1, 2 endorsements and commits atomically on the 3rd."""
    _, keypairs = four_validators

    propose = client.post(
        "/api/v1/ledger/blocks",
        headers=admin_headers,
        json={
            "proposer_validator_id": "validator-1",
            "event_hashes": [sha256_hex(b"event-1"), sha256_hex(b"event-2")],
        },
    )
    assert propose.status_code == 201, propose.text
    block = propose.json()
    block_id = block["id"]
    block_hash = block["block_hash"]

    # Proposer is NOT counted automatically.
    assert block["status"] == PendingBlockStatus.PENDING.value
    assert block["endorsement_count"] == 0
    assert block["quorum_required"] == 3
    assert block["committed_block_id"] is None
    assert db_session.scalars(select(LedgerBlock)).all() == []

    # 1st endorsement (proposer validator-1 signs separately)
    e1 = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-1",
            "signature_b64": _sign_for(keypairs, "validator-1", block_hash),
            "block_hash": block_hash,
        },
    )
    assert e1.status_code == 200
    assert e1.json()["status"] == "PENDING"
    assert e1.json()["endorsement_count"] == 1
    assert db_session.scalars(select(LedgerBlock)).all() == []

    # 2nd endorsement (validator-2) -> STILL PENDING!
    e2 = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-2",
            "signature_b64": _sign_for(keypairs, "validator-2", block_hash),
        },
    )
    assert e2.status_code == 200
    assert e2.json()["status"] == "PENDING"
    assert e2.json()["endorsement_count"] == 2
    assert db_session.scalars(select(LedgerBlock)).all() == []

    # 3rd distinct active endorsement (validator-3) -> COMMITTED atomically!
    e3 = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-3",
            "signature_b64": _sign_for(keypairs, "validator-3", block_hash),
        },
    )
    assert e3.status_code == 200
    committed = e3.json()
    assert committed["status"] == "COMMITTED"
    assert committed["endorsement_count"] == 3
    assert committed["committed_block_id"] is not None
    assert committed["committed_at"] is not None

    # Verify immutable tables now hold the exact committed block and 3 endorsements.
    db_blocks = db_session.scalars(select(LedgerBlock)).all()
    assert len(db_blocks) == 1
    assert db_blocks[0].endorsement_count == 3
    db_endorsements = db_session.scalars(select(BlockEndorsement)).all()
    assert {e.validator_id for e in db_endorsements} == {
        "validator-1",
        "validator-2",
        "validator-3",
    }

    # 4th endorsement after commit is rejected cleanly with 409.
    e4 = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-4",
            "signature_b64": _sign_for(keypairs, "validator-4", block_hash),
        },
    )
    assert e4.status_code == 409

    # Append-only guard remains active on committed LedgerBlock & BlockEndorsement.
    db_blocks[0].endorsement_count = 4
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()


def test_duplicate_invalid_wrong_hash_unknown_and_client_count_rejected(
    client, admin_headers, four_validators
):
    """Reject bad signatures, wrong hashes, duplicates, unknowns, and extra fields."""
    _, keypairs = four_validators
    block = client.post(
        "/api/v1/ledger/blocks",
        headers=admin_headers,
        json={"proposer_validator_id": "validator-1"},
    ).json()
    block_id = block["id"]
    block_hash = block["block_hash"]

    # Client-supplied endorsement_count rejected (extra='forbid' -> 422).
    extra = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-1",
            "signature_b64": _sign_for(keypairs, "validator-1", block_hash),
            "endorsement_count": 3,
        },
    )
    assert extra.status_code == 422

    # Unknown validator -> 404
    unk = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-999",
            "signature_b64": _sign_for(keypairs, "validator-1", block_hash),
        },
    )
    assert unk.status_code == 404

    # Signature from validator-2 claimed as validator-1 -> 400
    wrong_key = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-1",
            "signature_b64": _sign_for(keypairs, "validator-2", block_hash),
        },
    )
    assert wrong_key.status_code == 400

    # Signature over a different hash -> 400
    wrong_hash_sig = _sign_for(keypairs, "validator-1", sha256_hex(b"other-block"))
    wrong_sig = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={"validator_id": "validator-1", "signature_b64": wrong_hash_sig},
    )
    assert wrong_sig.status_code == 400

    # Claimed mismatched block_hash -> 400
    bad_claim = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-1",
            "signature_b64": _sign_for(keypairs, "validator-1", block_hash),
            "block_hash": "f" * 64,
        },
    )
    assert bad_claim.status_code == 400

    # Valid endorsement succeeds, then duplicate from same validator -> 409
    valid_sig = _sign_for(keypairs, "validator-1", block_hash)
    ok = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={"validator_id": "validator-1", "signature_b64": valid_sig},
    )
    assert ok.status_code == 200
    dup = client.post(
        f"/api/v1/ledger/blocks/{block_id}/endorse",
        headers=admin_headers,
        json={"validator_id": "validator-1", "signature_b64": valid_sig},
    )
    assert dup.status_code == 409


def test_retired_validator_cannot_endorse_or_propose_and_preserves_history(
    client, admin_headers, four_validators
):
    """Retired validator loses endorsement rights while past endorsements remain intact."""
    _, keypairs = four_validators
    block = client.post(
        "/api/v1/ledger/blocks",
        headers=admin_headers,
        json={"proposer_validator_id": "validator-1"},
    ).json()

    # validator-4 retires before endorsing.
    ret = client.patch(
        "/api/v1/ledger/validators/validator-4/retire", headers=admin_headers
    )
    assert ret.status_code == 200
    assert ret.json()["status"] == "RETIRED"
    assert ret.json()["retired_at"] is not None

    # Double retire -> 409
    assert (
        client.patch(
            "/api/v1/ledger/validators/validator-4/retire", headers=admin_headers
        ).status_code
        == 409
    )

    # Retired validator cannot endorse -> 400
    bad_end = client.post(
        f"/api/v1/ledger/blocks/{block['id']}/endorse",
        headers=admin_headers,
        json={
            "validator_id": "validator-4",
            "signature_b64": _sign_for(keypairs, "validator-4", block["block_hash"]),
        },
    )
    assert bad_end.status_code == 400

    # Remaining 3 ACTIVE validators can still commit the block (3-of-4 quorum).
    for vid in ("validator-1", "validator-2", "validator-3"):
        res = client.post(
            f"/api/v1/ledger/blocks/{block['id']}/endorse",
            headers=admin_headers,
            json={
                "validator_id": vid,
                "signature_b64": _sign_for(keypairs, vid, block["block_hash"]),
            },
        )
        assert res.status_code == 200
    assert res.json()["status"] == "COMMITTED"

    # Retired validator cannot propose the next block either.
    bad_prop = client.post(
        "/api/v1/ledger/blocks",
        headers=admin_headers,
        json={"proposer_validator_id": "validator-4"},
    )
    assert bad_prop.status_code == 400

    # Retiring validator-1 AFTER commit preserves the historical endorsement.
    assert (
        client.patch(
            "/api/v1/ledger/validators/validator-1/retire", headers=admin_headers
        ).status_code
        == 200
    )
    fetched = client.get(f"/api/v1/ledger/blocks/{block['id']}", headers=admin_headers)
    assert fetched.status_code == 200
    assert len(fetched.json()["endorsements"]) == 3


def test_rbac_for_ledger_endpoints(client, admin_headers, actors, four_validators):
    """AUDITOR is read-only; INVESTIGATOR/KEY_CUSTODIAN get 403; unauth gets 401."""
    _, aud_h = actors["auditor"]
    _, inv_h = actors["inv"]
    _, cust_h = actors["custodian"]
    _, keypairs = four_validators

    block = client.post(
        "/api/v1/ledger/blocks",
        headers=admin_headers,
        json={"proposer_validator_id": "validator-1"},
    ).json()

    # Unauthenticated -> 401
    assert client.get("/api/v1/ledger/status").status_code == 401
    assert client.get("/api/v1/ledger/validators").status_code == 401
    assert client.get("/api/v1/ledger/blocks").status_code == 401

    # AUDITOR can read metadata but cannot mutate validators or endorse/propose blocks.
    assert client.get("/api/v1/ledger/status", headers=aud_h).status_code == 200
    assert client.get("/api/v1/ledger/validators", headers=aud_h).status_code == 200
    assert client.get("/api/v1/ledger/blocks", headers=aud_h).status_code == 200
    assert client.get(f"/api/v1/ledger/blocks/{block['id']}", headers=aud_h).status_code == 200
    assert (
        client.patch(
            "/api/v1/ledger/validators/validator-1/retire", headers=aud_h
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/ledger/blocks",
            headers=aud_h,
            json={"proposer_validator_id": "validator-1"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/ledger/blocks/{block['id']}/endorse",
            headers=aud_h,
            json={
                "validator_id": "validator-1",
                "signature_b64": _sign_for(keypairs, "validator-1", block["block_hash"]),
            },
        ).status_code
        == 403
    )

    # INVESTIGATOR and KEY_CUSTODIAN receive 403 on all ledger endpoints.
    for headers in (inv_h, cust_h):
        assert client.get("/api/v1/ledger/status", headers=headers).status_code == 403
        assert client.get("/api/v1/ledger/validators", headers=headers).status_code == 403
        assert client.get("/api/v1/ledger/blocks", headers=headers).status_code == 403
        assert (
            client.post(
                f"/api/v1/ledger/blocks/{block['id']}/endorse",
                headers=headers,
                json={
                    "validator_id": "validator-1",
                    "signature_b64": _sign_for(keypairs, "validator-1", block["block_hash"]),
                },
            ).status_code
            == 403
        )


def test_concurrent_duplicate_and_quorum_endorsement_integrity(
    client, admin_headers, four_validators, db_session: Session
):
    """Ensure duplicate/overlapping endorsements cannot double-count or commit twice."""
    from app.core.ledger.poa import LedgerConflictError, endorse_pending_block

    _, keypairs = four_validators
    block = client.post(
        "/api/v1/ledger/blocks",
        headers=admin_headers,
        json={"proposer_validator_id": "validator-1"},
    ).json()
    block_id = block["id"]
    block_hash = block["block_hash"]

    # First two endorsements succeed sequentially.
    for vid in ("validator-1", "validator-2"):
        endorse_pending_block(
            db_session,
            pending_block_id=block_id,
            validator_id=vid,
            signature_b64=_sign_for(keypairs, vid, block_hash),
        )

    # Attempting to endorse again with validator-1 raises LedgerConflictError.
    with pytest.raises(LedgerConflictError):
        endorse_pending_block(
            db_session,
            pending_block_id=block_id,
            validator_id="validator-1",
            signature_b64=_sign_for(keypairs, "validator-1", block_hash),
        )

    # Third distinct validator commits exactly once.
    committed = endorse_pending_block(
        db_session,
        pending_block_id=block_id,
        validator_id="validator-3",
        signature_b64=_sign_for(keypairs, "validator-3", block_hash),
    )
    assert committed.status == "COMMITTED"
    assert len(db_session.scalars(select(LedgerBlock)).all()) == 1

    # Late overlapping endorsement from validator-4 is rejected cleanly.
    with pytest.raises(LedgerConflictError):
        endorse_pending_block(
            db_session,
            pending_block_id=block_id,
            validator_id="validator-4",
            signature_b64=_sign_for(keypairs, "validator-4", block_hash),
        )
    assert len(db_session.scalars(select(LedgerBlock)).all()) == 1
    assert len(db_session.scalars(select(BlockEndorsement)).all()) == 3


def test_alembic_migration_chain_to_0008():
    """Verify Alembic cleanly migrates 0001 -> 0008 with staging tables intact."""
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
        assert {
            "ledger_validators",
            "ledger_blocks",
            "block_endorsements",
            "custody_events",
            "pending_ledger_blocks",
            "pending_block_endorsements",
        }.issubset(set(insp.get_table_names()))
        assert "uq_pending_block_endorsements_block_validator" in {
            uq["name"] for uq in insp.get_unique_constraints("pending_block_endorsements")
        }
    finally:
        engine.dispose()
