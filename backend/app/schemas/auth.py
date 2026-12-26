"""Pydantic v2 schemas for user registration, login, and JWT responses."""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.schemas.user import UserResponse

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,50}$")
SPECIAL_CHAR_PATTERN = re.compile(r"[^A-Za-z0-9\s]")


def validate_password_strength(password: str) -> str:
    """Enforce baseline password complexity for all new BEAF-X accounts."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise ValueError("Password must include at least one digit.")
    if not SPECIAL_CHAR_PATTERN.search(password):
        raise ValueError("Password must include at least one special character.")
    return password


class RegisterRequest(BaseModel):
    """Public registration payload.

    Role selection is strictly forbidden (`extra='forbid'`): all publicly
    registered accounts receive the least-privilege `AUDITOR` role.
    """

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        cleaned = value.strip()
        if not USERNAME_PATTERN.fullmatch(cleaned):
            raise ValueError(
                "Username must be 3-50 characters and contain only letters, "
                "digits, underscores, hyphens, or dots."
            )
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        return validate_password_strength(value)


class LoginRequest(BaseModel):
    """Login request accepting either username or email plus password."""

    model_config = ConfigDict(extra="forbid")

    username_or_email: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("username_or_email")
    @classmethod
    def clean_identifier(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Username or email is required.")
        return cleaned


class TokenResponse(BaseModel):
    """Response returned after successful authentication."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(description="Token lifetime in seconds.")
    user: UserResponse
