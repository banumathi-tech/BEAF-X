"""Case management endpoints (BEAF-X Phase 3 - Module 3.1)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy import exists, func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

from app.core.security import require_roles
from app.db.session import get_db
from app.models.case import Case, CaseStatus
from app.models.case_assignment import AssignmentStatus, CaseAssignment
from app.models.role import RoleEnum
from app.models.user import User
from app.schemas.case import CaseCreate, CaseResponse, CaseUpdate

router = APIRouter(
    prefix="/cases",
    tags=["Cases"],
    dependencies=[Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR))],
)


def _to_case_response(case: Case) -> CaseResponse:
    return CaseResponse(
        id=case.id,
        case_number=case.case_number,
        title=case.title,
        description=case.description,
        status=CaseStatus(case.status),
        created_by=case.created_by,
        created_by_username=case.creator.username if case.creator else None,
        created_at=case.created_at,
        updated_at=case.updated_at,
    )


def ensure_case_access(case: Case, current_user: User, db: Session) -> None:
    """Allow ADMIN all cases; allow INVESTIGATOR if creator or actively assigned."""
    if current_user.role.name != RoleEnum.INVESTIGATOR.value:
        return

    if case.created_by == current_user.id:
        return

    has_active_assignment = db.scalar(
        select(
            exists().where(
                CaseAssignment.case_id == case.id,
                CaseAssignment.investigator_id == current_user.id,
                CaseAssignment.status == AssignmentStatus.ACTIVE.value,
            )
        )
    )
    if not has_active_assignment:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this case.",
        )


# Backwards-compatible internal alias used by existing case endpoints.
_ensure_case_access = ensure_case_access


@router.post(
    "",
    response_model=CaseResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new forensic case (ADMIN or INVESTIGATOR)",
)
def create_case(
    payload: CaseCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> CaseResponse:
    """Create a case with `created_by` strictly derived from the JWT user."""
    duplicate = db.scalars(
        select(Case).where(func.lower(Case.case_number) == payload.case_number.lower())
    ).first()
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A case with this case_number already exists.",
        )

    case = Case(
        case_number=payload.case_number,
        title=payload.title,
        description=payload.description,
        status=payload.status.value,
        created_by=current_user.id,
    )

    try:
        db.add(case)
        db.commit()
        db.refresh(case)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A case with this case_number already exists.",
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to create case due to a server error.",
        )

    case.creator = current_user
    return _to_case_response(case)


@router.get(
    "",
    response_model=list[CaseResponse],
    summary="List cases (ADMIN: all cases; INVESTIGATOR: created or actively assigned cases)",
)
def list_cases(
    status_filter: Optional[CaseStatus] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> list[CaseResponse]:
    """Return cases permitted for the authenticated user's role."""
    stmt = select(Case).options(joinedload(Case.creator))

    if current_user.role.name == RoleEnum.INVESTIGATOR.value:
        active_for_user = exists().where(
            CaseAssignment.case_id == Case.id,
            CaseAssignment.investigator_id == current_user.id,
            CaseAssignment.status == AssignmentStatus.ACTIVE.value,
        )
        stmt = stmt.where(or_(Case.created_by == current_user.id, active_for_user))

    if status_filter is not None:
        stmt = stmt.where(Case.status == status_filter.value)

    stmt = stmt.order_by(Case.created_at.desc(), Case.id.desc())
    cases = db.scalars(stmt).all()
    return [_to_case_response(case) for case in cases]


@router.get(
    "/{case_id}",
    response_model=CaseResponse,
    summary="Retrieve a single case by ID",
)
def get_case(
    case_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> CaseResponse:
    """Return a single case if the caller is ADMIN or the case owner."""
    case = db.scalars(
        select(Case).options(joinedload(Case.creator)).where(Case.id == case_id)
    ).first()
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found.",
        )

    _ensure_case_access(case, current_user, db)
    return _to_case_response(case)


@router.patch(
    "/{case_id}",
    response_model=CaseResponse,
    summary="Update a case (ADMIN: any case; INVESTIGATOR: own or actively assigned cases)",
)
def update_case(
    payload: CaseUpdate,
    case_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> CaseResponse:
    """Partially update permitted fields on an existing case."""
    case = db.scalars(
        select(Case).options(joinedload(Case.creator)).where(Case.id == case_id)
    ).first()
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found.",
        )

    _ensure_case_access(case, current_user, db)

    fields_to_update = payload.model_fields_set

    if "case_number" in fields_to_update and payload.case_number is not None:
        if payload.case_number.lower() != case.case_number.lower():
            duplicate = db.scalars(
                select(Case).where(
                    func.lower(Case.case_number) == payload.case_number.lower(),
                    Case.id != case.id,
                )
            ).first()
            if duplicate is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A case with this case_number already exists.",
                )
        case.case_number = payload.case_number

    if "title" in fields_to_update and payload.title is not None:
        case.title = payload.title

    if "description" in fields_to_update:
        case.description = payload.description

    if "status" in fields_to_update and payload.status is not None:
        case.status = payload.status.value

    creator = case.creator
    try:
        db.commit()
        db.refresh(case)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A case with this case_number already exists.",
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to update case due to a server error.",
        )

    case.creator = creator
    return _to_case_response(case)
