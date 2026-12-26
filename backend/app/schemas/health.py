"""Pydantic response schemas for health-check endpoints."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class RootResponse(BaseModel):
    """Basic metadata returned by the root endpoint."""

    service: str
    version: str
    environment: str
    docs_url: str
    health_url: str
    database_health_url: str


class HealthResponse(BaseModel):
    """Liveness response confirming the FastAPI backend is running."""

    status: Literal["ok"]
    service: str
    version: str
    environment: str
    timestamp: datetime = Field(description="Current UTC timestamp.")


class DatabaseHealthResponse(BaseModel):
    """Readiness response reporting PostgreSQL connectivity."""

    status: Literal["ok", "error"]
    database_configured: bool
    connected: bool
    database: Optional[str] = None
    server_version: Optional[str] = None
    error: Optional[str] = None
    timestamp: datetime = Field(description="Current UTC timestamp.")
