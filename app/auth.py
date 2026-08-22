"""Bearer-token auth stub.

WHAT THIS IS, AND WHAT IT IS NOT
===============================
It is a single shared secret checked against an env var. That is enough to stop
anything that can merely reach the port from driving the engine -- which matters
concretely here: the categorical override (fusion.py) lets any caller force an
ESCALATE simply by asserting a `sanctions_watchlist` indicator, with no
credibility check. An open endpoint therefore means an open escalation trigger.

It is NOT identity management. It cannot answer "who is calling", cannot scope
one caller to fewer permissions than another, has no rotation story, and has no
revocation short of redeploying with a new value. In particular it CANNOT
implement the per-feed sanctions allowlist described in the README -- that needs
per-caller identity, which a shared secret does not provide. Real IAM belongs to
the deploy owner at the infrastructure layer; this is the floor beneath it, not
a substitute for it.

DESIGN NOTES
============
* Fail closed. `Settings.__post_init__` refuses to start when AUTH_ENABLED is
  true and no token is configured. A misconfigured deploy breaks loudly rather
  than serving open endpoints quietly.
* Constant-time comparison via `secrets.compare_digest`, so a wrong token cannot
  be recovered by timing how long the rejection takes.
* The token is never logged, echoed in an error, or written to the audit log.
  Rejections say only that credentials were missing or invalid -- never which,
  and never what was expected.
* Health probes stay unauthenticated. Load balancers and container orchestrators
  probe without credentials, so /health and /ready live on a router that does
  not carry this dependency.
"""

from __future__ import annotations

import logging
import secrets

from fastapi import Depends, HTTPException, Request, status

from app.config import Settings, get_settings

logger = logging.getLogger("threatforge.auth")

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    # Deliberately identical for missing and wrong credentials: distinguishing
    # them tells an attacker which half of the problem they have solved.
    detail="missing or invalid credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def _extract_bearer(header_value: str | None) -> str | None:
    """Pull the token out of an `Authorization: Bearer <token>` header."""
    if not header_value:
        return None
    parts = header_value.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def require_bearer_token(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> None:
    """FastAPI dependency guarding a route or router.

    Returns None on success and raises 401 otherwise -- there is no caller
    identity to hand back, which is precisely the limitation documented above.
    """
    if not settings.auth_enabled:
        # Explicit opt-out only; the config layer refuses the accidental case.
        return None

    presented = _extract_bearer(request.headers.get("Authorization"))

    if presented is None:
        logger.warning(
            "auth rejected: no bearer token  path=%s request_id=%s",
            request.url.path, getattr(request.state, "request_id", "-"),
        )
        raise _UNAUTHORIZED

    # compare_digest over the encoded bytes; both operands are str-safe here.
    if not secrets.compare_digest(presented, settings.api_bearer_token):
        logger.warning(
            "auth rejected: invalid bearer token  path=%s request_id=%s",
            request.url.path, getattr(request.state, "request_id", "-"),
        )
        raise _UNAUTHORIZED

    return None
