"""CaseAssignment ORM model for BEAF-X investigator assignment (Module 3.2)."""

from __future__ import annotations

from datetime import datetime, timezone
import enum
from typing import TYPE_CHECKING, Optional

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.case import Case
    from app.models.user import User


class AssignmentStatus(str, enum.Enum):
    """Lifecycle states for a forensic case investigator assignment."""

    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CaseAssignment(Base):
    """Tracks historical and active investigator assignments for each case.

    Preserves all historical records: reassigning a case revokes the previous
    ACTIVE row and inserts a new ACTIVE row within the same transaction.
    """

    __tablename__ = "case_assignments"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ACTIVE', 'REVOKED')",
            name="ck_case_assignments_valid_status",
        ),
        CheckConstraint(
            "(status = 'ACTIVE' AND revoked_at IS NULL AND revoked_by IS NULL) "
            "OR (status = 'REVOKED' AND revoked_at IS NOT NULL AND revoked_by IS NOT NULL)",
            name="ck_case_assignments_revocation_consistency",
        ),
        # Enforce at most one ACTIVE assignment per case directly in PostgreSQL / SQLite.
        Index(
            "uq_case_assignments_one_active_per_case",
            "case_id",
            unique=True,
            postgresql_where=text("status = 'ACTIVE'"),
            sqlite_where=text("status = 'ACTIVE'"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    investigator_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    assigned_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=AssignmentStatus.ACTIVE.value, index=True
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_by: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )

    case: Mapped["Case"] = relationship("Case", foreign_keys=[case_id])
    investigator: Mapped["User"] = relationship("User", foreign_keys=[investigator_id])
    assigner: Mapped["User"] = relationship("User", foreign_keys=[assigned_by])
    revoker: Mapped[Optional["User"]] = relationship("User", foreign_keys=[revoked_by])
