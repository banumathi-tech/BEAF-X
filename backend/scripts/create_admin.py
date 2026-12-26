"""Safe local CLI script to bootstrap the initial BEAF-X ADMIN account.

Run manually from the backend directory:
    .\\.venv\\Scripts\\python.exe scripts\\create_admin.py

Never exposes a public HTTP endpoint and never hardcodes credentials.
Passwords are read with hidden terminal input via getpass.
"""

from getpass import getpass
from pathlib import Path
import sys

from pydantic import ValidationError
from sqlalchemy import func, or_, select

# Ensure backend/ is on sys.path when executed directly.
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import hash_password  # noqa: E402
from app.db.init_db import init_db  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.models.role import Role, RoleAssignmentLog, RoleEnum  # noqa: E402
from app.models.user import User  # noqa: E402
from app.schemas.auth import RegisterRequest  # noqa: E402


def main() -> int:
    if SessionLocal is None:
        print("Error: Database is not configured. Check backend/.env first.")
        return 1

    print("BEAF-X Initial Administrator Bootstrap (local CLI)")
    print("--------------------------------------------------")

    init_db()

    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip()
    password = getpass("Admin password (hidden): ")
    confirm_password = getpass("Confirm password (hidden): ")

    if password != confirm_password:
        print("Error: Passwords do not match.")
        return 1

    # Reuse the exact same username/email/password validation rules as the API.
    try:
        validated = RegisterRequest(username=username, email=email, password=password)
    except ValidationError as exc:
        print("Validation failed:")
        for error in exc.errors():
            field = ".".join(str(part) for part in error["loc"])
            print(f"  - {field}: {error['msg']}")
        return 1

    with SessionLocal() as db:
        existing = db.scalars(
            select(User).where(
                or_(
                    func.lower(User.username) == validated.username.lower(),
                    User.email == validated.email,
                )
            )
        ).first()
        if existing is not None:
            print("Error: A user with that username or email already exists.")
            return 1

        admin_role = db.scalars(
            select(Role).where(Role.name == RoleEnum.ADMIN.value)
        ).first()
        if admin_role is None:
            print("Error: ADMIN role is missing from the roles table.")
            return 1

        admin_user = User(
            username=validated.username,
            email=validated.email,
            password_hash=hash_password(validated.password),
            role_id=admin_role.id,
            is_active=True,
        )
        db.add(admin_user)
        db.flush()

        db.add(
            RoleAssignmentLog(
                user_id=admin_user.id,
                previous_role_id=None,
                new_role_id=admin_role.id,
                assigned_by_id=None,
                reason="Initial administrator created via local CLI bootstrap",
            )
        )
        db.commit()
        db.refresh(admin_user)

    print(
        f"Success: ADMIN user '{admin_user.username}' (id={admin_user.id}) created."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
