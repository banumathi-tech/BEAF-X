"""Pydantic v2 schemas for user profiles, roles, and admin role-assignment records."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.role import RoleEnum


class RoleResponse(BaseModel):
    """Public metadata for an RBAC role."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: RoleEnum
    description: str


class UserResponse(BaseModel):
    """Safe user profile schema — never includes password hashes or secrets."""

    id: int
    username: str
    email: EmailStr
    role: RoleEnum
    is_active: bool
    created_at: datetime


class UserRoleUpdate(BaseModel):
    """Admin-only payload for changing a user's RBAC role."""

    model_config = ConfigDict(extra="forbid")

    role: RoleEnum
    reason: Optional[str] = Field(default=None, max_length=255)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class RoleAssignmentLogResponse(BaseModel):
    """Audit log entry recording who assigned or changed a user's role and when."""

    id: int
    user_id: int
    username: str
    previous_role: Optional[RoleEnum] = None
    new_role: RoleEnum
    assigned_by_id: Optional[int] = None
    assigned_by_username: Optional[str] = None
    reason: Optional[str] = None
    created_at: datetime
