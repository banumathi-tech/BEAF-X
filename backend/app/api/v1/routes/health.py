"""Health-check endpoints for verifying API liveness and PostgreSQL connectivity."""

from datetime import datetime, timezone

from fastapi import APIRouter, Response, status

from app.core.config import settings
from app.db.session import check_database_connection
from app.schemas.health import DatabaseHealthResponse, HealthResponse

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("", response_model=HealthResponse, summary="API liveness check")
def health_check() -> HealthResponse:
    """Confirm that the FastAPI server is running and responsive."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(timezone.utc),
    )


@router.get(
    "/db",
    response_model=DatabaseHealthResponse,
    summary="PostgreSQL connectivity check",
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": DatabaseHealthResponse,
            "description": "Database is not configured or unreachable.",
        }
    },
)
def database_health_check(response: Response) -> DatabaseHealthResponse:
    """Verify live connectivity to PostgreSQL using SQLAlchemy."""
    result = check_database_connection()
    is_connected = bool(result["connected"])

    if not is_connected:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return DatabaseHealthResponse(
        status="ok" if is_connected else "error",
        database_configured=settings.is_database_configured,
        connected=is_connected,
        database=result["database"],
        server_version=result["server_version"],
        error=result["error"],
        timestamp=datetime.now(timezone.utc),
    )
