"""Pydantic v2 schemas for BEAF-X forensic case management (Module 3.1)."""

from datetime import datetime
import re
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.case import CaseStatus

CASE_NUMBER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$")


def _validate_case_number(value: str) -> str:
    cleaned = value.strip()
    if not CASE_NUMBER_PATTERN.fullmatch(cleaned):
        raise ValueError(
            "case_number must be 3-64 characters, start with a letter or digit, "
            "and contain only letters, digits, '.', '_', '/', or '-'."
        )
    return cleaned


def _validate_title(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) < 3:
        raise ValueError("title must be at least 3 non-whitespace characters.")
    return cleaned


def _validate_description(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


class CaseCreate(BaseModel):
    """Payload for creating a new forensic case.

    `extra='forbid'` rejects client-supplied ownership fields such as
    `created_by`; ownership is always derived from the authenticated JWT user.
    """

    model_config = ConfigDict(extra="forbid")

    case_number: str = Field(min_length=3, max_length=64)
    title: str = Field(min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=5000)
    status: CaseStatus = Field(default=CaseStatus.OPEN)

    @field_validator("case_number")
    @classmethod
    def check_case_number(cls, value: str) -> str:
        return _validate_case_number(value)

    @field_validator("title")
    @classmethod
    def check_title(cls, value: str) -> str:
        return _validate_title(value)

    @field_validator("description")
    @classmethod
    def check_description(cls, value: Optional[str]) -> Optional[str]:
        return _validate_description(value)


class CaseUpdate(BaseModel):
    """Partial update payload for an existing forensic case."""

    model_config = ConfigDict(extra="forbid")

    case_number: Optional[str] = Field(default=None, min_length=3, max_length=64)
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    description: Optional[str] = Field(default=None, max_length=5000)
    status: Optional[CaseStatus] = None

    @field_validator("case_number")
    @classmethod
    def check_case_number(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            raise ValueError("case_number cannot be null.")
        return _validate_case_number(value)

    @field_validator("title")
    @classmethod
    def check_title(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            raise ValueError("title cannot be null.")
        return _validate_title(value)

    @field_validator("description")
    @classmethod
    def check_description(cls, value: Optional[str]) -> Optional[str]:
        return _validate_description(value)

    @field_validator("status")
    @classmethod
    def check_status(cls, value: Optional[CaseStatus]) -> Optional[CaseStatus]:
        if value is None:
            raise ValueError("status cannot be null.")
        return value

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> "CaseUpdate":
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided for update.")
        return self


class CaseResponse(BaseModel):
    """Serialized case record returned by the API."""

    id: int
    case_number: str
    title: str
    description: Optional[str] = None
    status: CaseStatus
    created_by: int
    created_by_username: Optional[str] = None
    created_at: datetime
    updated_at: datetime
