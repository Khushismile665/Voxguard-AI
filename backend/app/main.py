"""VoxGuard AI FastAPI entry point."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.analytics import router as analytics_router
from app.api.calls import router as calls_router
from app.api.violations import router as violations_router
from app.config import get_settings
from app.database import connection as db_conn
from app.services.policy_engine import seed_default_policies


def verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Optional API key guard when API_KEY is configured in environment."""
    configured = get_settings().api_key
    if configured and x_api_key != configured:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize schema, warm ML/policy singletons, and seed baseline compliance rules."""
    db_conn.init_db()
    db = db_conn.SessionLocal()
    try:
        seed_default_policies(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="VoxGuard AI — Voice Agent Safety & Invariant Verification Platform",
        version="1.0.0",
        description="Enterprise real-time & batch safety auditing, PII redaction, policy enforcement, and invariant verification.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    auth_dep = [Depends(verify_api_key)]
    app.include_router(calls_router, dependencies=auth_dep)
    app.include_router(violations_router, dependencies=auth_dep)
    app.include_router(analytics_router, dependencies=auth_dep)

    @app.get("/health", tags=["System"])
    def health_check() -> dict[str, str]:
        return {
            "status": "healthy",
            "service": "voxguard-ai",
            "policy_version": get_settings().active_policy_version,
        }

    # Serve built React dashboard if available (unified production deployment)
    here = Path(__file__).resolve()
    for parent in (here.parents[2], here.parents[1]):
        frontend_dist = parent / "frontend" / "dist"
        if frontend_dist.exists():
            app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")
            break

    return app


app = create_app()
