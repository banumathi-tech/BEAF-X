"""Local CLI script to provision 4 distinct Ed25519 validator identities (Phase 3.6.3).

Run manually from the backend directory:
    .\\.venv\\Scripts\\python.exe scripts\\init_validators.py

Security guarantees:
- Generates 4 separate Ed25519 keypairs (validator-1 .. validator-4).
- Saves PRIVATE keys ONLY inside the gitignored local keystore directory
  (`private_storage/validator_keys/` by default) using exclusive creation
  so existing keys are never overwritten.
- Registers ONLY public keys and SHA-256 fingerprints in PostgreSQL.
- Never prints or logs private key contents.
"""

from pathlib import Path
import sys

from sqlalchemy import select

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.core.ledger.keystore import (  # noqa: E402
    DEFAULT_VALIDATOR_IDS,
    provision_validator_keystore,
)
from app.core.ledger.poa import LedgerError, register_validator  # noqa: E402
from app.core.ledger.signing import LedgerSigningError  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.models.role import Role, RoleEnum  # noqa: E402
from app.models.user import User  # noqa: E402


def main() -> int:
    if SessionLocal is None:
        print("Error: Database is not configured. Check backend/.env first.")
        return 1

    keys_dir = settings.get_validator_keys_path()
    print("BEAF-X 4-Validator PoA Keystore Setup (local CLI)")
    print("-------------------------------------------------")
    print(f"Target local keystore directory: {keys_dir}")
    print("Private keys will NOT be printed or stored in PostgreSQL.")

    try:
        keypairs = provision_validator_keystore(keys_dir, DEFAULT_VALIDATOR_IDS)
    except LedgerSigningError as exc:
        print(f"Keystore error: {exc}")
        return 1

    with SessionLocal() as db:
        admin = db.scalars(
            select(User)
            .join(Role, User.role_id == Role.id)
            .where(Role.name == RoleEnum.ADMIN.value, User.is_active.is_(True))
            .order_by(User.id.asc())
            .limit(1)
        ).first()
        added_by_id = admin.id if admin is not None else None

        for kp in keypairs:
            try:
                register_validator(
                    db,
                    validator_id=kp.validator_id,
                    display_name=f"BEAF-X Prototype {kp.validator_id}",
                    public_key_b64=kp.public_key_b64,
                    added_by_user_id=added_by_id,
                    max_active_validators=settings.poa_validator_count,
                )
                print(
                    f"Registered {kp.validator_id} "
                    f"(fingerprint={kp.key_fingerprint[:16]}...)"
                )
            except LedgerError as exc:
                print(f"Database registration error for {kp.validator_id}: {exc}")
                return 1

    print("Success: 4 validator identities provisioned (quorum = 3 of 4).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
