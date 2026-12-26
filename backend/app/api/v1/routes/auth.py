"""Authentication endpoints: register, login, and current user profile."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

from app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    password_needs_rehash,
    verify_dummy_password,
    verify_password,
)
from app.db.session import get_db
from app.models.role import Role, RoleAssignmentLog, RoleEnum
from app.models.user import User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse
from app.schemas.user import UserResponse

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _to_user_response(user: User) -> UserResponse:
    """Map an ORM User instance to a safe Pydantic UserResponse."""
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        role=RoleEnum(user.role.name),
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user (always assigned least-privilege AUDITOR role)",
)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> UserResponse:
    """Create a new user account with Argon2id password hashing.

    Security policy:
    - Users cannot choose their own role (extra JSON fields such as `role` are rejected).
    - Public `ADMIN` registration is strictly forbidden.
    - Every new public account is assigned `AUDITOR` until promoted by an `ADMIN`.
    """
    existing = db.scalars(
        select(User).where(
            or_(
                func.lower(User.username) == payload.username.lower(),
                User.email == payload.email,
            )
        )
    ).first()
    if existing is not None:
        if existing.email == payload.email:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email address already exists.",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This username is already taken.",
        )

    auditor_role = db.scalars(
        select(Role).where(Role.name == RoleEnum.AUDITOR.value)
    ).first()
    if auditor_role is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="System roles are not initialized.",
        )

    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role_id=auditor_role.id,
        is_active=True,
    )

    try:
        db.add(user)
        db.flush()  # Populate user.id before writing the role-assignment audit record.

        db.add(
            RoleAssignmentLog(
                user_id=user.id,
                previous_role_id=None,
                new_role_id=auditor_role.id,
                assigned_by_id=None,
                reason="Initial public registration (default least-privilege AUDITOR role)",
            )
        )
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email address is already registered.",
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to register account due to a server error.",
        )

    user.role = auditor_role
    return _to_user_response(user)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate and obtain a signed JWT access token",
)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Verify credentials using Argon2id and return a signed JWT access token.

    Always returns the same generic 401 message on failure so attackers cannot
    determine whether a username/email exists.
    """
    identifier = payload.username_or_email
    identifier_lower = identifier.lower()

    stmt = (
        select(User)
        .options(joinedload(User.role))
        .where(
            or_(
                func.lower(User.username) == identifier_lower,
                User.email == identifier_lower,
            )
        )
    )
    user = db.scalars(stmt).first()

    if user is None:
        verify_dummy_password(payload.password)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not verify_password(payload.password, user.password_hash) or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Upgrade Argon2 parameters transparently if library defaults advance.
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
        db.commit()

    try:
        access_token, expires_in = create_access_token(
            user_id=user.id,
            username=user.username,
            role=user.role.name,
        )
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is not configured.",
        )

    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=_to_user_response(user),
    )


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get the currently authenticated user profile",
)
def read_current_user(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return the authenticated caller's ID, username, email, and role."""
    return _to_user_response(current_user)
