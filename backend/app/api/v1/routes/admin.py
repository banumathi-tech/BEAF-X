"""Administrator-only user and role management endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

from app.core.security import require_roles
from app.db.session import get_db
from app.models.role import Role, RoleAssignmentLog, RoleEnum
from app.models.user import User
from app.schemas.user import RoleAssignmentLogResponse, UserResponse, UserRoleUpdate

router = APIRouter(
    prefix="/admin",
    tags=["Administration"],
    dependencies=[Depends(require_roles(RoleEnum.ADMIN))],
)


def _to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        role=RoleEnum(user.role.name),
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.get(
    "/users",
    response_model=list[UserResponse],
    summary="List all user accounts (ADMIN only)",
)
def list_users(db: Session = Depends(get_db)) -> list[UserResponse]:
    """Return all registered accounts without exposing password hashes."""
    stmt = select(User).options(joinedload(User.role)).order_by(User.id.asc())
    users = db.scalars(stmt).all()
    return [_to_user_response(user) for user in users]


@router.patch(
    "/users/{user_id}/role",
    response_model=UserResponse,
    summary="Assign or update a user's role (ADMIN only)",
)
def update_user_role(
    user_id: int,
    payload: UserRoleUpdate,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> UserResponse:
    """Promote or change a user's RBAC role and record the audit trail entry."""
    target_user = db.scalars(
        select(User).options(joinedload(User.role)).where(User.id == user_id)
    ).first()
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    new_role = db.scalars(
        select(Role).where(Role.name == payload.role.value)
    ).first()
    if new_role is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Requested role is not initialized.",
        )

    previous_role = target_user.role
    if previous_role.id == new_role.id:
        return _to_user_response(target_user)

    # Prevent locking the system out by demoting the last active administrator.
    if (
        previous_role.name == RoleEnum.ADMIN.value
        and new_role.name != RoleEnum.ADMIN.value
    ):
        admin_count = db.scalar(
            select(func.count(User.id))
            .join(Role, User.role_id == Role.id)
            .where(Role.name == RoleEnum.ADMIN.value, User.is_active.is_(True))
        )
        if admin_count is not None and admin_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the last active administrator.",
            )

    try:
        target_user.role_id = new_role.id
        db.add(
            RoleAssignmentLog(
                user_id=target_user.id,
                previous_role_id=previous_role.id,
                new_role_id=new_role.id,
                assigned_by_id=current_admin.id,
                reason=payload.reason or f"Role changed by admin '{current_admin.username}'",
            )
        )
        db.commit()
        db.refresh(target_user)
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to update user role due to a server error.",
        )

    target_user.role = new_role
    return _to_user_response(target_user)


@router.get(
    "/role-assignments",
    response_model=list[RoleAssignmentLogResponse],
    summary="View role assignment audit history (ADMIN only)",
)
def list_role_assignments(
    db: Session = Depends(get_db),
) -> list[RoleAssignmentLogResponse]:
    """Return role assignment and change records ordered newest first."""
    stmt = (
        select(RoleAssignmentLog)
        .options(
            joinedload(RoleAssignmentLog.user),
            joinedload(RoleAssignmentLog.assigned_by),
            joinedload(RoleAssignmentLog.previous_role),
            joinedload(RoleAssignmentLog.new_role),
        )
        .order_by(RoleAssignmentLog.created_at.desc(), RoleAssignmentLog.id.desc())
    )
    logs = db.scalars(stmt).all()

    return [
        RoleAssignmentLogResponse(
            id=entry.id,
            user_id=entry.user_id,
            username=entry.user.username,
            previous_role=RoleEnum(entry.previous_role.name) if entry.previous_role else None,
            new_role=RoleEnum(entry.new_role.name),
            assigned_by_id=entry.assigned_by_id,
            assigned_by_username=entry.assigned_by.username if entry.assigned_by else None,
            reason=entry.reason,
            created_at=entry.created_at,
        )
        for entry in logs
    ]
