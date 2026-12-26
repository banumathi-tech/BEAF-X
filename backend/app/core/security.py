"""Password hashing (Argon2id), JWT token utilities, and FastAPI auth/RBAC dependencies."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.db.session import get_db
from app.models.role import RoleEnum
from app.models.user import User

# Maintained Argon2id password hasher with secure library defaults.
_password_hasher = PasswordHasher()

# Precomputed dummy hash used during failed username lookups to reduce timing leakage.
_DUMMY_PASSWORD_HASH: Optional[str] = None

# HTTP Bearer scheme enables pasting JWT access tokens into Swagger UI's "Authorize" modal.
bearer_scheme = HTTPBearer(auto_error=False)


def _get_dummy_hash() -> str:
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = _password_hasher.hash("dummy-timing-equalization-value")
    return _DUMMY_PASSWORD_HASH


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_dummy_password(plain_password: str) -> None:
    """Run Argon2 verification against a dummy hash when a user account is not found."""
    verify_password(plain_password, _get_dummy_hash())


def password_needs_rehash(password_hash: str) -> bool:
    """Return True if stored hash parameters should be upgraded."""
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def _get_jwt_secret() -> str:
    """Return the configured JWT signing secret or raise if missing/weak."""
    if not settings.is_jwt_configured or settings.jwt_secret_key is None:
        raise RuntimeError(
            "JWT_SECRET_KEY is not configured or is shorter than 32 characters. "
            "Set a strong random secret in backend/.env."
        )
    return settings.jwt_secret_key.strip()


def create_access_token(
    *,
    user_id: int,
    username: str,
    role: str,
    expires_delta: Optional[timedelta] = None,
) -> tuple[str, int]:
    """Create a signed JWT access token and return (token, expires_in_seconds)."""
    secret = _get_jwt_secret()
    now = datetime.now(timezone.utc)
    lifetime = expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
    expire_at = now + lifetime

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expire_at.timestamp()),
    }

    token = jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)
    return token, max(int(lifetime.total_seconds()), 0)


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify JWT signature, expiration, and required claims."""
    secret = _get_jwt_secret()
    payload = jwt.decode(
        token,
        secret,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "exp", "iat"]},
    )

    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Unexpected token type.")

    return payload


def _unauthorized(detail: str = "Could not validate authentication credentials.") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """FastAPI dependency that authenticates the caller from a Bearer JWT token."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise _unauthorized("Authentication required.")

    try:
        payload = decode_access_token(credentials.credentials)
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is not configured.",
        )
    except jwt.ExpiredSignatureError:
        raise _unauthorized("Access token has expired.")
    except jwt.InvalidTokenError:
        raise _unauthorized("Invalid authentication token.")

    subject = payload.get("sub")
    try:
        user_id = int(subject)
    except (TypeError, ValueError):
        raise _unauthorized("Invalid authentication token.")

    stmt = select(User).options(joinedload(User.role)).where(User.id == user_id)
    user = db.scalars(stmt).first()
    if user is None or not user.is_active:
        raise _unauthorized("User account is inactive or no longer exists.")

    return user


def require_roles(*allowed_roles: RoleEnum) -> Callable[..., User]:
    """Return a FastAPI dependency enforcing backend RBAC for the specified roles."""
    allowed_names = {role.value for role in allowed_roles}

    def _role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role is None or current_user.role.name not in allowed_names:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action.",
            )
        return current_user

    return _role_checker
