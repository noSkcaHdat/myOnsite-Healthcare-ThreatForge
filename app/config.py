"""Central, env-driven configuration.

Every tunable lives here and is read from the environment (loaded from .env in
local dev via python-dotenv). Nothing in the codebase should call os.getenv
directly -- that keeps the container story simple: the image ships no config,
the platform injects it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache

from dotenv import load_dotenv

# Local dev convenience only. In a container the platform supplies real env
# vars and .env will simply not exist, which load_dotenv handles silently.
# override=False means real env vars always beat the .env file.
load_dotenv(override=False)


def _get_str(key: str, default: str) -> str:
    value = os.getenv(key)
    return default if value is None or value.strip() == "" else value.strip()


def _get_int(key: str, default: int) -> int:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"env var {key!r} must be an integer, got {raw!r}") from exc


def _get_float(key: str, default: float) -> float:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"env var {key!r} must be a float, got {raw!r}") from exc


def _get_csv(key: str, default: str) -> tuple[str, ...]:
    raw = _get_str(key, default)
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


def _get_bool(key: str, default: bool) -> bool:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Immutable snapshot of configuration for this process."""

    # --- service identity -------------------------------------------------
    app_name: str = field(default_factory=lambda: _get_str("APP_NAME", "ThreatForge Reconciliation Engine"))
    app_env: str = field(default_factory=lambda: _get_str("APP_ENV", "local"))
    api_version: str = field(default_factory=lambda: _get_str("API_VERSION", "v1"))
    service_version: str = field(default_factory=lambda: _get_str("SERVICE_VERSION", "0.1.0"))

    # --- network ----------------------------------------------------------
    # 0.0.0.0 so the container is reachable from outside its network namespace.
    host: str = field(default_factory=lambda: _get_str("HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _get_int("PORT", 8000))

    # --- observability ----------------------------------------------------
    log_level: str = field(default_factory=lambda: _get_str("LOG_LEVEL", "INFO"))

    # --- credibility model weights ---------------------------------------
    # These four must sum to 1.0 (enforced in __post_init__). They are a
    # judgment call, documented in app/services/credibility.py -- tunable here
    # without a code change so they can be re-calibrated from demo results.
    cred_w_track_record: float = field(default_factory=lambda: _get_float("CRED_W_TRACK_RECORD", 0.40))
    cred_w_false_positive: float = field(default_factory=lambda: _get_float("CRED_W_FALSE_POSITIVE", 0.25))
    cred_w_corroboration: float = field(default_factory=lambda: _get_float("CRED_W_CORROBORATION", 0.20))
    cred_w_freshness: float = field(default_factory=lambda: _get_float("CRED_W_FRESHNESS", 0.15))

    # Intel older than this horizon scores 0.0 on freshness (linear decay to it).
    cred_freshness_horizon_hours: float = field(
        default_factory=lambda: _get_float("CRED_FRESHNESS_HORIZON_HOURS", 168.0))
    # Independent corroborating sources needed for full corroboration credit.
    cred_corroboration_target: float = field(
        default_factory=lambda: _get_float("CRED_CORROBORATION_TARGET", 3.0))
    # First-party telemetry is inherently self-corroborating -- we observed the
    # transaction ourselves. This is the floor internal signals start from.
    cred_first_party_floor: float = field(
        default_factory=lambda: _get_float("CRED_FIRST_PARTY_FLOOR", 0.50))

    # Band cutoffs for labelling a credibility score.
    cred_band_high: float = field(default_factory=lambda: _get_float("CRED_BAND_HIGH", 0.75))
    cred_band_moderate: float = field(default_factory=lambda: _get_float("CRED_BAND_MODERATE", 0.50))

    # --- fusion: confidence weights --------------------------------------
    # Must sum to 1.0 (enforced below). Judgment call, documented in
    # app/services/fusion.py.
    fusion_w_agreement: float = field(default_factory=lambda: _get_float("FUSION_W_AGREEMENT", 0.50))
    fusion_w_credibility: float = field(default_factory=lambda: _get_float("FUSION_W_CREDIBILITY", 0.35))
    fusion_w_coverage: float = field(default_factory=lambda: _get_float("FUSION_W_COVERAGE", 0.15))

    # A single-source verdict cannot be cross-checked, so it is capped below a
    # corroborated one and its agreement term is neutral rather than perfect.
    fusion_single_source_coverage: float = field(
        default_factory=lambda: _get_float("FUSION_SINGLE_SOURCE_COVERAGE", 0.60))
    fusion_single_source_agreement: float = field(
        default_factory=lambda: _get_float("FUSION_SINGLE_SOURCE_AGREEMENT", 0.50))

    # Severity divergence at or above this counts as a conflict needing resolution.
    fusion_conflict_threshold: float = field(
        default_factory=lambda: _get_float("FUSION_CONFLICT_THRESHOLD", 0.35))

    # --- fusion: escalation policy ---------------------------------------
    # Escalation requires BOTH a high risk score AND high confidence -- the PRD
    # asks that "only high-confidence alerts are escalated to human analysts".
    fusion_escalate_risk: float = field(default_factory=lambda: _get_float("FUSION_ESCALATE_RISK", 0.70))
    fusion_escalate_confidence: float = field(
        default_factory=lambda: _get_float("FUSION_ESCALATE_CONFIDENCE", 0.65))
    fusion_monitor_risk: float = field(default_factory=lambda: _get_float("FUSION_MONITOR_RISK", 0.35))

    # --- auth stub --------------------------------------------------------
    # A shared bearer token, NOT real IAM -- the deploy owner handles identity,
    # rotation and per-caller policy at the infrastructure layer. This exists so
    # the endpoints are not open to anyone who can reach the port, which matters
    # because the categorical override lets any caller force an ESCALATE by
    # asserting a sanctions indicator (see fusion.py).
    auth_enabled: bool = field(default_factory=lambda: _get_bool("AUTH_ENABLED", True))
    api_bearer_token: str = field(default_factory=lambda: _get_str("API_BEARER_TOKEN", ""))

    # --- API response shape ----------------------------------------------
    # Full explanation trace inline by default (~8KB/response). If the deploy
    # layer finds that too heavy, flip this to false: the response then carries
    # trace_id only, and the full trace remains retrievable from the audit log
    # under that id. One env var, no code change, no contract break -- the key
    # is simply absent rather than renamed.
    response_include_trace: bool = field(
        default_factory=lambda: _get_bool("RESPONSE_INCLUDE_TRACE", True))

    # Seed for the mocked fixture streams served by entity_id lookups.
    mock_seed: int = field(default_factory=lambda: _get_int("MOCK_SEED", 42))

    # --- audit log --------------------------------------------------------
    # Append-only JSON Lines. Path is env-driven so a container can mount a
    # volume or point it at a shared path without a code change.
    audit_log_path: str = field(default_factory=lambda: _get_str("AUDIT_LOG_PATH", "logs/audit.jsonl"))
    audit_enabled: bool = field(default_factory=lambda: _get_bool("AUDIT_ENABLED", True))

    # --- fusion: categorical override ------------------------------------
    # Indicator types that force escalation regardless of the weighted score.
    # These are regulatory facts, not probabilistic predictions -- see the
    # CATEGORICAL OVERRIDE section of app/services/fusion.py.
    fusion_categorical_indicators: tuple[str, ...] = field(
        default_factory=lambda: _get_csv(
            "FUSION_CATEGORICAL_INDICATORS",
            "sanctions_watchlist,ofac_sdn,pep_watchlist,law_enforcement_freeze",
        )
    )

    def __post_init__(self) -> None:
        total = (self.cred_w_track_record + self.cred_w_false_positive
                 + self.cred_w_corroboration + self.cred_w_freshness)
        if abs(total - 1.0) > 1e-6:
            raise ValueError(
                f"credibility weights must sum to 1.0, got {total:.6f}. "
                "Check CRED_W_TRACK_RECORD / CRED_W_FALSE_POSITIVE / "
                "CRED_W_CORROBORATION / CRED_W_FRESHNESS."
            )

        # Fail CLOSED. If auth is on but no token was supplied, refuse to start
        # rather than serving open endpoints -- a misconfigured deploy should be
        # loudly broken, never quietly unauthenticated.
        if self.auth_enabled and not self.api_bearer_token:
            raise ValueError(
                "AUTH_ENABLED is true but API_BEARER_TOKEN is empty. Set a token, "
                "or set AUTH_ENABLED=false to explicitly opt out (local dev only). "
                "Refusing to start with unauthenticated endpoints."
            )

        conf_total = (self.fusion_w_agreement + self.fusion_w_credibility
                      + self.fusion_w_coverage)
        if abs(conf_total - 1.0) > 1e-6:
            raise ValueError(
                f"fusion confidence weights must sum to 1.0, got {conf_total:.6f}. "
                "Check FUSION_W_AGREEMENT / FUSION_W_CREDIBILITY / FUSION_W_COVERAGE."
            )

    @property
    def api_prefix(self) -> str:
        return f"/api/{self.api_version}"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached settings accessor. Use FastAPI's Depends(get_settings) in routes."""
    return Settings()
