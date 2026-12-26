"""Investigator assignment endpoints (BEAF-X Phase 3 - Module 3.2)."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Path, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

from app.core.security import require_roles
from app.db.session import get_db
from app.models.case import Case, CaseStatus
from app.models.case_assignment import AssignmentStatus, CaseAssignment
from app.models.role import RoleEnum
from app.models.user import User
from app.schemas.case_assignment import (
    CaseAssignmentCreate,
    CaseAssignmentResponse,
    MyAssignmentResponse,
)

router = APIRouter(tags=["Case Assignments"])


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_assignment_response(assignment: CaseAssignment) -> CaseAssignmentResponse:
    return CaseAssignmentResponse(
        id=assignment.id,
        case_id=assignment.case_id,
        investigator_id=assignment.investigator_id,
        investigator_username=(
            assignment.investigator.username if assignment.investigator else None
        ),
        assigned_by=assignment.assigned_by,
        assigned_by_username=assignment.assigner.username if assignment.assigner else None,
        assigned_at=assignment.assigned_at,
        status=AssignmentStatus(assignment.status),
        revoked_at=assignment.revoked_at,
        revoked_by=assignment.revoked_by,
        revoked_by_username=assignment.revoker.username if assignment.revoker else None,
    )


@router.post(
    "/cases/{case_id}/assignments",
    response_model=CaseAssignmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Assign or reassign an investigator to a case (ADMIN only)",
)
def assign_investigator(
    payload: CaseAssignmentCreate,
    case_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> CaseAssignmentResponse:
    """Assign an active INVESTIGATOR to an existing case.

    If another investigator currently holds the ACTIVE assignment for the case,
    that previous assignment is revoked and preserved in history, and the new
    assignment is created atomically in the same database transaction.
    """
    case = db.scalars(select(Case).where(Case.id == case_id)).first()
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found.",
        )

    investigator = db.scalars(
        select(User).options(joinedload(User.role)).where(User.id == payload.investigator_id)
    ).first()
    if investigator is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found.",
        )
    if not investigator.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot assign an inactive user.",
        )
    if investigator.role is None or investigator.role.name != RoleEnum.INVESTIGATOR.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only users with the INVESTIGATOR role can be assigned to a case.",
        )

    active_assignment = db.scalars(
        select(CaseAssignment).where(
            CaseAssignment.case_id == case.id,
            CaseAssignment.status == AssignmentStatus.ACTIVE.value,
        )
    ).first()

    if active_assignment is not None:
        if active_assignment.investigator_id == investigator.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This investigator is already actively assigned to the case.",
            )

    now = _utc_now()
    new_assignment = CaseAssignment(
        case_id=case.id,
        investigator_id=investigator.id,
        assigned_by=current_admin.id,
        assigned_at=now,
        status=AssignmentStatus.ACTIVE.value,
    )

    try:
        if active_assignment is not None:
            active_assignment.status = AssignmentStatus.REVOKED.value
            active_assignment.revoked_at = now
            active_assignment.revoked_by = current_admin.id
            # Flush revocation first so the partial unique index permits inserting
            # the replacement ACTIVE record inside the same transaction.
            db.flush()

        db.add(new_assignment)
        db.commit()
        db.refresh(new_assignment)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active assignment conflict occurred. Please retry.",
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to assign investigator due to a server error.",
        )

    new_assignment.investigator = investigator
    new_assignment.assigner = current_admin
    new_assignment.revoker = None
    return _to_assignment_response(new_assignment)


@router.get(
    "/cases/{case_id}/assignments",
    response_model=list[CaseAssignmentResponse],
    summary="View assignment history for a case (ADMIN only)",
)
def list_case_assignments(
    case_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> list[CaseAssignmentResponse]:
    """Return both ACTIVE and historical REVOKED assignments newest first."""
    case_exists = db.scalar(select(Case.id).where(Case.id == case_id))
    if case_exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found.",
        )

    stmt = (
        select(CaseAssignment)
        .options(
            joinedload(CaseAssignment.investigator),
            joinedload(CaseAssignment.assigner),
            joinedload(CaseAssignment.revoker),
        )
        .where(CaseAssignment.case_id == case_id)
        .order_by(CaseAssignment.assigned_at.desc(), CaseAssignment.id.desc())
    )
    assignments = db.scalars(stmt).all()
    return [_to_assignment_response(entry) for entry in assignments]


@router.get(
    "/my-assignments",
    response_model=list[MyAssignmentResponse],
    summary="List the authenticated investigator's active assigned cases (INVESTIGATOR only)",
)
def list_my_assignments(
    db: Session = Depends(get_db),
    current_investigator: User = Depends(require_roles(RoleEnum.INVESTIGATOR)),
) -> list[MyAssignmentResponse]:
    """Return only ACTIVE assignments for the currently authenticated investigator."""
    stmt = (
        select(CaseAssignment)
        .options(joinedload(CaseAssignment.case))
        .where(
            CaseAssignment.investigator_id == current_investigator.id,
            CaseAssignment.status == AssignmentStatus.ACTIVE.value,
        )
        .order_by(CaseAssignment.assigned_at.desc(), CaseAssignment.id.desc())
    )
    assignments = db.scalars(stmt).all()

    return [
        MyAssignmentResponse(
            assignment_id=entry.id,
            assigned_at=entry.assigned_at,
            case_id=entry.case.id,
            case_number=entry.case.case_number,
            case_title=entry.case.title,
            case_description=entry.case.description,
            case_status=CaseStatus(entry.case.status),
            case_created_by=entry.case.created_by,
        )
        for entry in assignments
    ]


@router.patch(
    "/assignments/{assignment_id}/revoke",
    response_model=CaseAssignmentResponse,
    summary="Revoke an active case assignment (ADMIN only)",
)
def revoke_assignment(
    assignment_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> CaseAssignmentResponse:
    """Revoke an active assignment while preserving the historical record."""
    stmt = (
        select(CaseAssignment)
        .options(
            joinedload(CaseAssignment.investigator),
            joinedload(CaseAssignment.assigner),
            joinedload(CaseAssignment.revoker),
        )
        .where(CaseAssignment.id == assignment_id)
    )
    assignment = db.scalars(stmt).first()
    if assignment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assignment not found.",
        )

    if assignment.status == AssignmentStatus.REVOKED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Assignment is already revoked.",
        )

    investigator = assignment.investigator
    assigner = assignment.assigner
    assignment.status = AssignmentStatus.REVOKED.value
    assignment.revoked_at = _utc_now()
    assignment.revoked_by = current_admin.id

    try:
        db.commit()
        db.refresh(assignment)
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to revoke assignment due to a server error.",
        )

    assignment.investigator = investigator
    assignment.assigner = assigner
    assignment.revoker = current_admin
    return _to_assignment_response(assignment)
