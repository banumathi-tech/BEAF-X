"""Role model, fixed role definitions, and role-assignment audit log model."""

from __future__ import annotations

from datetime import datetime, timezone
import enum
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.user import User


class RoleEnum(str, enum.Enum):
    """Fixed RBAC roles supported by BEAF-X."""

    ADMIN = "ADMIN"
    INVESTIGATOR = "INVESTIGATOR"
    KEY_CUSTODIAN = "KEY_CUSTODIAN"
    AUDITOR = "AUDITOR"


ROLE_DESCRIPTIONS: dict[RoleEnum, str] = {
    RoleEnum.ADMIN: "Manage users, assign roles, and manage system configuration.",
    RoleEnum.INVESTIGATOR: "Create cases and manage evidence for assigned cases.",
    RoleEnum.KEY_CUSTODIAN: "Review and approve or reject evidence key-release requests.",
    RoleEnum.AUDITOR: (
        "View authorised audit records and custody history without automatic "
        "evidence-decryption privileges."
    ),
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Role(Base):
    """Database table storing the four fixed BEAF-X RBAC roles."""

    __tablename__ = "roles"
    __table_args__ = (
        CheckConstraint(
            "name IN ('ADMIN', 'INVESTIGATOR', 'KEY_CUSTODIAN', 'AUDITOR')",
            name="ck_roles_valid_name",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    users: Mapped[List["User"]] = relationship("User", back_populates="role")


class RoleAssignmentLog(Base):
    """Append-only audit trail recording every role assignment and change."""

    __tablename__ = "role_assignment_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    previous_role_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("roles.id", ondelete="RESTRICT"), nullable=True
    )
    new_role_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    # Nullable only for system-assigned initial public registration (AUDITOR)
    # or local CLI bootstrap of the first ADMIN; always populated for admin changes.
    assigned_by_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    user: Mapped["User"] = relationship("User", foreign_keys=[user_id])
    assigned_by: Mapped[Optional["User"]] = relationship("User", foreign_keys=[assigned_by_id])
    previous_role: Mapped[Optional["Role"]] = relationship("Role", foreign_keys=[previous_role_id])
    new_role: Mapped["Role"] = relationship("Role", foreign_keys=[new_role_id])
