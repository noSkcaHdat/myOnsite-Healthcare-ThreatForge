"""Liveness / readiness endpoints. Deliberately unauthenticated so that
container orchestrators and load balancers can probe them without credentials.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.config import Settings, get_settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health(settings: Settings = Depends(get_settings)) -> dict:
    """Liveness probe -- process is up and serving."""
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.service_version,
        "env": settings.app_env,
        "api_prefix": settings.api_prefix,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/ready")
def ready(settings: Settings = Depends(get_settings)) -> dict:
    """Readiness probe -- dependencies resolved, safe to route traffic here."""
    return {
        "status": "ready",
        "checks": {"config": "loaded"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
