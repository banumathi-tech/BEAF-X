"""Pydantic v2 schemas for BEAF-X investigator case assignments (Module 3.2)."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.case import CaseStatus
from app.models.case_assignment import AssignmentStatus


class CaseAssignmentCreate(BaseModel):
    """ADMIN-only payload to assign or reassign an investigator to a case.

    `extra='forbid'` rejects client-supplied audit fields such as `assigned_by`
    or `status`; those are always controlled by the backend.
    """

    model_config = ConfigDict(extra="forbid")

    investigator_id: int = Field(..., ge=1)


class CaseAssignmentResponse(BaseModel):
    """Serialized case assignment record (active or historical)."""

    id: int
    case_id: int
    investigator_id: int
    investigator_username: Optional[str] = None
    assigned_by: int
    assigned_by_username: Optional[str] = None
    assigned_at: datetime
    status: AssignmentStatus
    revoked_at: Optional[datetime] = None
    revoked_by: Optional[int] = None
    revoked_by_username: Optional[str] = None


class MyAssignmentResponse(BaseModel):
    """Active assignment summary returned to an investigator via /my-assignments."""

    assignment_id: int
    assigned_at: datetime
    case_id: int
    case_number: str
    case_title: str
    case_description: Optional[str] = None
    case_status: CaseStatus
    case_created_by: int
