"""Local dev launcher. Reads HOST/PORT from env -- never hardcoded.

In a container you would normally invoke uvicorn directly:
    uvicorn app.main:app --host $HOST --port $PORT
This script exists so `python run.py` does the same thing locally.
"""

from __future__ import annotations

import uvicorn

from app.config import get_settings


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        reload=settings.app_env == "local",
    )


if __name__ == "__main__":
    main()
