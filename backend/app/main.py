"""Main entry point for the BEAF-X FastAPI backend (Phase 1 + Phase 2)."""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError

from app.api.v1.routes.admin import router as admin_router
from app.api.v1.routes.auth import router as auth_router
from app.api.v1.routes.case_assignments import router as case_assignments_router
from app.api.v1.routes.cases import router as cases_router
from app.api.v1.routes.evidence import router as evidence_router
from app.api.v1.routes.health import router as health_router
from app.api.v1.routes.ledger import router as ledger_router
from app.core.config import settings
from app.db.init_db import init_db
from app.schemas.health import RootResponse

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Ensure Phase 2 tables and fixed RBAC roles exist when the server starts."""
    try:
        init_db()
    except SQLAlchemyError:
        logger.warning(
            "Database initialization skipped at startup because PostgreSQL is unreachable."
        )
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "BEAF-X: An Intelligent and Privacy-Aware Blockchain Framework for "
        "Secure Digital Forensic Evidence Management and Lifecycle Verification. "
        "Provides core API health checks, PostgreSQL connectivity, Argon2id + JWT "
        "authentication, and backend-enforced Role-Based Access Control (RBAC)."
    ),
    debug=settings.debug,
    lifespan=lifespan,
)

# Restrict CORS to explicit origins configured in environment variables.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Register Phase 1, Phase 2 & Phase 3 (Modules 3.1 - 3.6.3) routers
app.include_router(health_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api/v1")
app.include_router(admin_router, prefix="/api/v1")
app.include_router(cases_router, prefix="/api/v1")
app.include_router(case_assignments_router, prefix="/api/v1")
app.include_router(evidence_router, prefix="/api/v1")
app.include_router(ledger_router, prefix="/api/v1")


@app.get("/", response_model=RootResponse, tags=["Root"], summary="API metadata")
def root() -> RootResponse:
    """Return basic service metadata and key Phase 1 endpoint paths."""
    return RootResponse(
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        docs_url="/docs",
        health_url="/api/v1/health",
        database_health_url="/api/v1/health/db",
    )
