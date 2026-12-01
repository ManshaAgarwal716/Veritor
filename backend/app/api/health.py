from fastapi import APIRouter, HTTPException
from sqlalchemy import text

from app.config import get_settings
from app.db.session import get_engine
from app.schemas.common import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> HealthResponse:
    return HealthResponse()


@router.get("/ready")
def ready() -> HealthResponse:
    """Confirm that persistent storage is reachable before serving production traffic."""
    settings = get_settings()
    if settings.require_database:
        engine = get_engine()
        if engine is None:
            raise HTTPException(status_code=503, detail="Database unavailable")
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Database unavailable") from exc
    return HealthResponse()
