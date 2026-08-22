"""ThreatForge reconciliation engine -- application entrypoint.

Owned slice: ingestion -> normalization -> credibility (stubbed) -> fusion ->
explainability -> REST + audit. ML scoring and cloud/IAM are owned by
teammates and are reached only through the seams documented in
app/services/credibility.py and app/auth.py.
"""

from __future__ import annotations

import logging
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.routers import health, reconcile

settings = get_settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("threatforge")


def create_app() -> FastAPI:
    """App factory -- keeps construction testable and free of import-time side effects."""
    app = FastAPI(
        title=settings.app_name,
        version=settings.service_version,
        description=(
            "Real-time threat reconciliation engine. Fuses internal transaction "
            "anomalies with external threat intelligence into a single explainable "
            "risk score."
        ),
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        """Attach a correlation id and measure latency on every request.

        The NFR budget is <2s end-to-end, so every response carries its own
        server-side timing -- we never have to guess after the fact.
        """
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        started = time.perf_counter()
        request.state.request_id = request_id
        try:
            response = await call_next(request)
        except Exception:
            elapsed_ms = (time.perf_counter() - started) * 1000
            logger.exception("request_failed id=%s path=%s elapsed_ms=%.2f",
                             request_id, request.url.path, elapsed_ms)
            return JSONResponse(
                status_code=500,
                content={"detail": "internal error", "request_id": request_id},
                headers={"X-Request-ID": request_id},
            )
        elapsed_ms = (time.perf_counter() - started) * 1000
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.2f}"
        logger.info("request id=%s %s %s -> %s in %.2fms", request_id,
                    request.method, request.url.path, response.status_code, elapsed_ms)
        return response

    app.include_router(health.router)
    app.include_router(reconcile.router)

    return app


app = create_app()
