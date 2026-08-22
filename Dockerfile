# ThreatForge reconciliation engine -- container image.
#
# The image ships CODE ONLY. No .env, no secrets, no config values are baked in:
# app/config.py reads everything from the environment, so the platform injects
# configuration at runtime (see docker-compose.yml / `docker run --env-file`).
#
# Two stages so the compiler-and-pip-cache layer never reaches the runtime
# image: the builder resolves dependencies into a virtualenv, the runtime stage
# copies just that venv plus app/.

# ---------------------------------------------------------------------------
# Stage 1 -- builder: resolve dependencies into a self-contained venv
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

# A venv (rather than --user or system site-packages) makes the artifact a
# single directory that the runtime stage can copy wholesale.
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

# Only requirements.txt -- fastapi, uvicorn, pydantic, python-dotenv. No DB
# driver and no build toolchain: every pin resolves to a manylinux wheel, so
# there is nothing to compile here.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2 -- runtime
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

# HOST/PORT mirror app/config.py's own defaults -- 0.0.0.0 so the container is
# reachable outside its network namespace. Both stay overridable at runtime.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    HOST=0.0.0.0 \
    PORT=8000

# Non-root, no shell, no home: the process needs neither. Fixed uid/gid so a
# mounted log volume has a stable owner to chown to on the host side.
RUN groupadd --system --gid 1001 threatforge \
 && useradd --system --uid 1001 --gid threatforge --no-create-home --shell /usr/sbin/nologin threatforge

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv

# Application code only. run.py is deliberately NOT copied -- it is the local
# dev launcher (with --reload); the container invokes uvicorn directly below.
COPY --chown=threatforge:threatforge app/ ./app/

# AUDIT_LOG_PATH defaults to the relative path logs/audit.jsonl, which resolves
# under this WORKDIR to /app/logs/audit.jsonl. Pre-create it owned by the app
# user so the append-only log is writable both bare and with a volume mounted
# over it. Mount a volume here to make decisions outlive the container.
RUN mkdir -p /app/logs && chown threatforge:threatforge /app/logs
VOLUME ["/app/logs"]

USER threatforge

EXPOSE 8000

# /health is unauthenticated by design (app/routers/health.py), so the probe
# needs no token. urllib from the venv rather than curl/wget: the runtime image
# ships no HTTP client and this needs no extra package. urlopen raises on a
# non-2xx status, which exits non-zero and marks the container unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import os,sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8000')+'/health', timeout=4).status==200 else 1)"]

# uvicorn directly, not run.py. sh -c so $HOST/$PORT expand at start time;
# exec so uvicorn becomes PID 1 and receives SIGTERM for a clean shutdown.
#
# Single process on purpose: the audit log's dedupe index is process-local
# (app/services/audit.py), so adding --workers N would let N workers each log
# the same decision once. Scale with replicas behind a load balancer, or add
# --workers only alongside the shared store that document calls for.
CMD ["sh", "-c", "exec uvicorn app.main:app --host \"$HOST\" --port \"$PORT\""]
