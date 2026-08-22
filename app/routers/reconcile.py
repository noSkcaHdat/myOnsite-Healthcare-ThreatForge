"""REST surface for the reconciliation engine.

WIRING
======
One request runs the whole pipeline, synchronously, in order:

    load/accept signals  (step 1)
      -> score credibility  (step 2)
      -> fuse into risk + confidence  (step 3)
      -> build explanation trace  (step 4)
      -> append to the audit log  (step 5)
      -> respond

Nothing is deferred to a background task and nothing is cached: every request
recomputes from scratch. That is a deliberate choice, not a shortcut --

  * GET re-runs fusion rather than looking up a stored decision. A lookup would
    mean scanning the append-only audit file for every query (O(n) in decisions
    made), which is the wrong shape for a hot path and would drag a real
    datastore into a slice that does not otherwise need one.
  * Recomputation is cheap (sub-millisecond for the whole pipeline on mocked
    data), so there is nothing to gain by caching and a staleness bug to lose.
  * It keeps the service stateless, so it scales horizontally with no shared
    state beyond the audit file.

WHAT IS DELIBERATELY EASY TO CHANGE
===================================
Every decision flagged as "pending teammate confirmation" is a single env var:

    HOST / PORT              network binding
    RESPONSE_INCLUDE_TRACE   full trace inline vs trace_id only
    MOCK_SEED                which fixture dataset the entity lookups serve
    AUDIT_LOG_PATH           where decisions are written

Turning off the inline trace omits the `explanation` key rather than renaming
or restructuring anything, so a client written against the full response keeps
working -- it just stops receiving the heavy field, and can fetch the trace
from the audit log by trace_id instead.

AUTH
====
Every route on this router requires a bearer token, applied as a router-level
dependency so a newly added route cannot accidentally ship unauthenticated.
Health probes live on a different router and stay open.

This is a shared-secret stub, not IAM -- it has no notion of WHO is calling, so
it cannot implement the per-feed sanctions allowlist described in the README.
That still belongs to the deploy owner's layer (see app/auth.py and fusion.py).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, model_validator

from app.auth import require_bearer_token
from app.config import Settings, get_settings
from app.mocks.generators import known_entity_ids, load_entity_signals, scenario_labels
from app.mocks.schemas import ExternalThreatSignal, InternalTransactionSignal
from app.services.audit import record_decision
from app.services.explain import build_trace
from app.services.fusion import fuse

logger = logging.getLogger("threatforge.reconcile")

router = APIRouter(
    prefix="/api/v1",
    tags=["reconciliation"],
    # Applied at router level so a new route cannot be added unauthenticated by
    # forgetting a decorator -- the guard is opt-out, not opt-in.
    dependencies=[Depends(require_bearer_token)],
)


# ---------------------------------------------------------------------------
# Request / response contracts
# ---------------------------------------------------------------------------

class ReconcileRequest(BaseModel):
    """Either name an entity (served from the mocked streams) or post raw signals."""

    entity_id: str | None = Field(
        default=None,
        description="Look the signal pair up from the mocked streams.",
        examples=["ACC-10203"],
    )
    internal: InternalTransactionSignal | None = Field(
        default=None, description="Raw internal transaction signal.")
    external: ExternalThreatSignal | None = Field(
        default=None, description="Raw external threat signal.")

    @model_validator(mode="after")
    def _require_something(self) -> "ReconcileRequest":
        if self.entity_id is None and self.internal is None and self.external is None:
            raise ValueError(
                "provide either entity_id, or at least one of internal/external"
            )
        if self.internal and self.external and self.internal.entity_id != self.external.entity_id:
            raise ValueError(
                f"signals describe different entities "
                f"({self.internal.entity_id!r} vs {self.external.entity_id!r}); "
                f"reconciliation is per-entity"
            )
        return self


class ReconcileResponse(BaseModel):
    """The reconciled alert.

    Field names are stable -- `explanation` may be absent when
    RESPONSE_INCLUDE_TRACE is false, but nothing is renamed or restructured.
    """

    entity_id: str
    risk_score: float
    confidence: float
    confidence_band: str
    action: str = Field(description="ESCALATE | REVIEW | MONITOR -- the operational verdict.")
    computed_action: str = Field(description="What the weighted pipeline concluded, pre-rules.")
    decision_type: str = Field(description="COMPUTED or RULE_BASED (categorical override).")
    timestamp: str
    trace_id: str = Field(description="Content hash of this decision; matches the audit log line.")
    coverage: str
    sources_used: list[str]
    conflict: dict[str, Any]
    audit: dict[str, Any]
    explanation: dict[str, Any] | None = Field(
        default=None,
        description="Full step-by-step trace. Omitted when RESPONSE_INCLUDE_TRACE=false; "
                    "retrievable from the audit log by trace_id.",
    )


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

def _run_pipeline(
    internal: InternalTransactionSignal | None,
    external: ExternalThreatSignal | None,
    settings: Settings,
) -> ReconcileResponse:
    """Steps 2-5 in order, then shape the response."""
    now = datetime.now(timezone.utc)

    result = fuse(internal, external, settings=settings, now=now)      # steps 2 + 3
    trace = build_trace(result, settings=settings, now=now)            # step 4
    write = record_decision(result, trace, settings=settings, now=now)  # step 5

    override = result.categorical_override
    logger.info(
        "reconciled entity=%s risk=%.4f confidence=%.4f computed=%s final=%s "
        "type=%s trace=%s audit=%s",
        result.entity_id, result.risk_score, result.confidence,
        result.computed_action, result.action,
        "RULE_BASED" if override.decisive else "COMPUTED",
        trace.trace_id, write.record_type,
    )

    return ReconcileResponse(
        entity_id=result.entity_id,
        risk_score=round(result.risk_score, 4),
        confidence=round(result.confidence, 4),
        confidence_band=result.confidence_band,
        action=result.action,
        computed_action=result.computed_action,
        decision_type="RULE_BASED" if override.decisive else "COMPUTED",
        timestamp=result.evaluated_at.isoformat(),
        trace_id=trace.trace_id,
        coverage=result.coverage,
        sources_used=[c.source for c in result.contributions],
        conflict={
            "detected": result.conflict_detected,
            "divergence": round(result.conflict_divergence, 4),
            "dominant_source": result.dominant_source,
            "resolution": result.conflict_resolution,
        },
        audit={
            "trace_id": write.trace_id,
            "record_type": write.record_type,
            "occurrence": write.occurrence,
            "written": write.written,
        },
        explanation=trace.as_dict() if settings.response_include_trace else None,
    )


def _load_or_404(
    entity_id: str, settings: Settings
) -> tuple[InternalTransactionSignal | None, ExternalThreatSignal | None]:
    internal, external = load_entity_signals(entity_id, seed=settings.mock_seed)
    if internal is None and external is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "unknown entity_id",
                "entity_id": entity_id,
                "known_entity_ids": known_entity_ids(),
            },
        )
    return internal, external


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.post("/reconcile", response_model=ReconcileResponse,
             response_model_exclude_none=True)
def reconcile(
    request: ReconcileRequest,
    settings: Settings = Depends(get_settings),
) -> ReconcileResponse:
    """Reconcile one entity into a single risk verdict.

    Accepts either an `entity_id` (served from the mocked streams) or a raw
    signal pair. Posting one side only is valid -- a missing counterpart is a
    normal condition and is reflected in reduced coverage and confidence.
    """
    if request.entity_id is not None and request.internal is None and request.external is None:
        internal, external = _load_or_404(request.entity_id, settings)
    else:
        internal, external = request.internal, request.external

    return _run_pipeline(internal, external, settings)


@router.get("/reconcile/{entity_id}", response_model=ReconcileResponse,
            response_model_exclude_none=True)
def reconcile_get(
    entity_id: str,
    settings: Settings = Depends(get_settings),
) -> ReconcileResponse:
    """Re-run reconciliation for an entity from the mocked streams.

    Recomputes fresh every call -- this is NOT a lookup of a stored decision.
    """
    internal, external = _load_or_404(entity_id, settings)
    return _run_pipeline(internal, external, settings)


@router.get("/entities")
def list_entities(
    include_labels: bool = Query(True, description="Include the scenario each entity demonstrates."),
) -> dict:
    """Entities the mocked streams can serve, so a client can discover valid ids."""
    ids = known_entity_ids()
    payload: dict[str, Any] = {"count": len(ids), "entity_ids": ids}
    if include_labels:
        payload["scenarios"] = scenario_labels()
    return payload
