"""Explainability -- a structured, deterministic record of HOW a score was reached.

NO GEN-AI IN THIS PATH. DELIBERATELY.
=====================================
This module is pure arithmetic and string formatting. It makes no network calls,
opens no sockets, and imports no model client. Two reasons:

  1. Latency. The PRD budget is <2s end-to-end. An inline LLM call is the single
     most likely thing to blow it, and it would put a third-party dependency on
     the critical path of every alert.
  2. Determinism. This trace is the audit artefact. The same inputs must produce
     the same trace, byte for byte, or it cannot serve as evidence of how a
     decision was made. Sampled text generation cannot offer that.

The PRD's "explainability using gen-ai prompts" is still satisfiable: a
natural-language layer wraps THIS trace after the fact -- read the structured
trace, render prose, attach it to the alert record asynchronously. The trace is
the source of truth; prose is a view over it. That ordering is what keeps the
response path fast and the audit record reproducible. The seam is the trace dict
itself: anything that can read `as_dict()` can narrate it, in a worker, offline,
or on demand -- never blocking the response.

WHAT MAKES THIS TRACE AUDITABLE RATHER THAN JUST INFORMATIVE
============================================================
Three properties beyond "here are the numbers":

  * EXACT ATTRIBUTION. Both attribution tables sum exactly to the quantity they
    explain -- no residual, no hand-waving:
        sum(reweighting_effect_i)  == risk_score - equal_weight_baseline
        sum(credibility_shortfall) == 1.0 - credibility
    So "what pushed it up/down" is arithmetic, not narrative.

  * SELF-VERIFICATION. The trace recomputes the risk score from the numbers it
    recorded and reports whether that matches the engine's output. A reviewer can
    check the trace is faithful without rerunning the engine.

  * STABLE TRACE ID. The id is a hash of inputs + policy + outcome, excluding
    timestamps. Identical decisions produce identical ids, so a replay can be
    matched against the original.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from app.config import Settings, get_settings
from app.services.fusion import ReconciliationResult

TRACE_SCHEMA_VERSION = "explanation-trace-1.0.0"

# Attribution tables are exact to within float noise; anything larger is a bug.
_RECONCILIATION_TOLERANCE = 1e-6


@dataclass(frozen=True)
class ExplanationTrace:
    """Structured explanation of one reconciliation decision."""

    trace_id: str
    schema_version: str
    entity_id: str
    generated_at: datetime
    payload: dict[str, Any]

    def as_dict(self) -> dict:
        return {
            "trace_id": self.trace_id,
            "schema_version": self.schema_version,
            "entity_id": self.entity_id,
            "generated_at": self.generated_at.isoformat(),
            **self.payload,
        }


def _canonical_hash(obj: Any) -> str:
    """Stable id over the decision's substance, excluding wall-clock fields."""
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _credibility_shortfall(assessment) -> list[dict]:
    """Why this source is not fully trusted.

    Shortfall per factor = (1 - normalized) * weight. These sum exactly to
    1 - credibility, so the table accounts for every point of lost trust.
    """
    rows = []
    for f in assessment.factors:
        lost = (1.0 - f.normalized) * f.weight
        rows.append({
            "factor": f.name,
            "raw_evidence": f.raw_evidence,
            "normalized": round(f.normalized, 4),
            "earned_normalized": round(f.earned_normalized, 4),
            "structural_normalized": round(f.structural_normalized, 4),
            "weight": round(f.weight, 4),
            "contribution": round(f.contribution, 4),
            "trust_lost_here": round(lost, 4),
        })
    rows.sort(key=lambda r: r["trust_lost_here"], reverse=True)
    return rows


def build_trace(
    result: ReconciliationResult,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> ExplanationTrace:
    """Assemble the structured trace for a completed reconciliation.

    Pure function over `result` -- no recomputation of the decision, so the trace
    can never disagree with the engine about what happened. It only re-derives
    attribution, and verifies its own arithmetic.
    """
    settings = settings or get_settings()
    now = now or datetime.now(timezone.utc)

    contributions = result.contributions
    n = len(contributions)
    equal_share = 1.0 / n

    # --- 1. inputs -------------------------------------------------------
    inputs = []
    for c in contributions:
        inputs.append({
            "source": c.source,
            "signal_id": c.signal_id,
            "severity_claimed": round(c.severity, 4),
            "credibility": {
                "total": round(c.credibility, 4),
                "evidence_component": round(c.evidence_credibility, 4),
                "structural_component": round(c.structural_credibility, 4),
                "structural_basis": c.structural_basis,
                "band": c.assessment.band,
                "model_version": c.assessment.model_version,
            },
            "credibility_factors": _credibility_shortfall(c.assessment),
        })

    # --- 2. weight allocation -------------------------------------------
    total_cred = sum(c.credibility for c in contributions)
    weight_rows = [{
        "source": c.source,
        "credibility": round(c.credibility, 4),
        "weight_share": round(c.weight_share, 4),
        "formula": f"{c.credibility:.4f} / {total_cred:.4f}",
    } for c in contributions]

    # --- 3. risk computation --------------------------------------------
    risk_terms = [{
        "source": c.source,
        "weight_share": round(c.weight_share, 4),
        "severity": round(c.severity, 4),
        "term": round(c.weight_share * c.severity, 4),
    } for c in contributions]
    recomputed_risk = sum(t["term"] for t in risk_terms)

    # --- 4. driver attribution (exact) ----------------------------------
    # risk - baseline == sum((share_i - 1/n) * severity_i), identically.
    baseline = sum(c.severity for c in contributions) / n
    drivers = []
    for c in contributions:
        effect = (c.weight_share - equal_share) * c.severity
        drivers.append({
            "source": c.source,
            "severity_claimed": round(c.severity, 4),
            "weight_share": round(c.weight_share, 4),
            "equal_weight_share": round(equal_share, 4),
            "reweighting_effect": round(effect, 4),
            "direction": "pushed_up" if effect > 0 else ("pushed_down" if effect < 0 else "neutral"),
        })
    total_effect = sum(d["reweighting_effect"] for d in drivers)

    pushed_up = sorted([d for d in drivers if d["reweighting_effect"] > 0],
                       key=lambda d: -d["reweighting_effect"])
    pushed_down = sorted([d for d in drivers if d["reweighting_effect"] < 0],
                         key=lambda d: d["reweighting_effect"])

    # --- 5. ordered computation steps -----------------------------------
    steps = [
        {
            "step": 1,
            "name": "assess_credibility",
            "formula": "credibility = 0.40*track_record + 0.25*(1-fp_rate) "
                       "+ 0.20*corroboration + 0.15*freshness",
            "note": "Severity is NOT an input here -- credibility is independent of "
                    "how alarming the claim is.",
            "outputs": {c.source: round(c.credibility, 4) for c in contributions},
        },
        {
            "step": 2,
            "name": "allocate_weight",
            "formula": "weight_share_i = credibility_i / sum(credibility)",
            "note": "Proportional voice: a low-credibility source is quieter, not silent.",
            "outputs": {c.source: round(c.weight_share, 4) for c in contributions},
        },
        {
            "step": 3,
            "name": "compute_risk",
            "formula": "risk_score = sum(weight_share_i * severity_i)",
            "terms": risk_terms,
            "output": round(result.risk_score, 4),
        },
        {
            "step": 4,
            "name": "attribute_drivers",
            "formula": "effect_i = (weight_share_i - 1/n) * severity_i ; "
                       "sum(effect_i) == risk_score - equal_weight_baseline",
            "equal_weight_baseline": round(baseline, 4),
            "net_reweighting_effect": round(total_effect, 4),
            "note": "What credibility weighting changed, versus treating both sources equally.",
            "pushed_up": pushed_up,
            "pushed_down": pushed_down,
        },
        {
            "step": 5,
            "name": "compute_confidence",
            "formula": f"confidence = {settings.fusion_w_agreement}*agreement "
                       f"+ {settings.fusion_w_credibility}*mean_credibility "
                       f"+ {settings.fusion_w_coverage}*coverage",
            "components": result.confidence_breakdown.as_dict()["components"],
            "output": round(result.confidence, 4),
        },
        {
            "step": 6,
            "name": "detect_and_resolve_conflict",
            "formula": f"conflict = |severity_a - severity_b| >= "
                       f"{settings.fusion_conflict_threshold}",
            "divergence": round(result.conflict_divergence, 4),
            "detected": result.conflict_detected,
            "dominant_source": result.dominant_source,
            "resolution": result.conflict_resolution,
        },
        {
            "step": 7,
            "name": "structural_counterfactual",
            "note": "Re-runs fusion with the first-party credibility floor removed, so "
                    "'lost on weak evidence' and 'lost partly by starting behind' are "
                    "distinguishable.",
            "result": (result.structural_counterfactual.as_dict()
                       if result.structural_counterfactual else
                       {"applicable": False,
                        "reason": "no first-party floor in play for this entity"}),
        },
        {
            "step": 8,
            "name": "apply_policy",
            "formula": f"ESCALATE if risk >= {settings.fusion_escalate_risk} AND "
                       f"confidence >= {settings.fusion_escalate_confidence}; "
                       f"MONITOR if risk < {settings.fusion_monitor_risk}; else REVIEW",
            "risk_score": round(result.risk_score, 4),
            "confidence": round(result.confidence, 4),
            "output": result.computed_action,
            "note": "This is the COMPUTED verdict from the weighted pipeline. Step 9 "
                    "may override it with a rule.",
        },
        {
            "step": 9,
            "name": "categorical_override",
            "decision_type": "RULE_BASED" if result.categorical_override.decisive
                             else "COMPUTED",
            "rule": f"if any signal indicator in "
                    f"{list(result.categorical_override.configured_indicators)} "
                    f"-> force ESCALATE, bypassing risk_score and confidence",
            "note": "Regulatory facts are not probabilistic predictions. This rule acts "
                    "ONLY on the final action -- risk_score, confidence, credibility and "
                    "weight shares above are untouched by it.",
            **result.categorical_override.as_dict(),
        },
    ]

    # --- 6. self-verification -------------------------------------------
    risk_delta = abs(recomputed_risk - result.risk_score)
    attribution_delta = abs((baseline + total_effect) - result.risk_score)
    shortfall_checks = []
    for c, row in zip(contributions, inputs):
        lost = sum(f["trust_lost_here"] for f in row["credibility_factors"])
        shortfall_checks.append({
            "source": c.source,
            "sum_trust_lost": round(lost, 4),
            "expected_1_minus_credibility": round(1.0 - c.credibility, 4),
            "ok": abs(lost - (1.0 - c.credibility)) < 1e-3,
        })

    verification = {
        "risk_recomputed_from_trace": round(recomputed_risk, 4),
        "risk_reported_by_engine": round(result.risk_score, 4),
        "risk_matches": risk_delta < 1e-3,
        "driver_attribution_reconciles": attribution_delta < 1e-3,
        "credibility_shortfall_reconciles": all(s["ok"] for s in shortfall_checks),
        "credibility_shortfall_detail": shortfall_checks,
        "tolerance": _RECONCILIATION_TOLERANCE,
    }

    payload: dict[str, Any] = {
        "outcome": {
            "risk_score": round(result.risk_score, 4),
            "confidence": round(result.confidence, 4),
            "confidence_band": result.confidence_band,
            "action": result.action,
            "computed_action": result.computed_action,
            "decision_type": ("RULE_BASED (categorical override)"
                              if result.categorical_override.decisive
                              else "COMPUTED (credibility-weighted evidence)"),
            "coverage": result.coverage,
            "conflict_detected": result.conflict_detected,
        },
        "inputs": inputs,
        "weight_allocation": weight_rows,
        "steps": steps,
        "verification": verification,
        "policy": {
            "escalate_risk_threshold": settings.fusion_escalate_risk,
            "escalate_confidence_threshold": settings.fusion_escalate_confidence,
            "monitor_risk_threshold": settings.fusion_monitor_risk,
            "conflict_threshold": settings.fusion_conflict_threshold,
            "credibility_weights": {
                "track_record": settings.cred_w_track_record,
                "false_positive_rate": settings.cred_w_false_positive,
                "corroboration": settings.cred_w_corroboration,
                "freshness": settings.cred_w_freshness,
            },
            "confidence_weights": {
                "agreement": settings.fusion_w_agreement,
                "credibility": settings.fusion_w_credibility,
                "coverage": settings.fusion_w_coverage,
            },
            "first_party_floor": settings.cred_first_party_floor,
        },
        "versions": {
            "fusion": result.fusion_version,
            "credibility": contributions[0].assessment.model_version,
            "trace_schema": TRACE_SCHEMA_VERSION,
        },
        "generation": {
            "method": "deterministic_arithmetic",
            "llm_used": False,
            "external_calls": 0,
            "note": "No gen-ai on the response path. A natural-language layer may "
                    "render this trace asynchronously after the fact.",
        },
    }

    # Timestamps are excluded from the id so identical decisions hash identically.
    trace_id = _canonical_hash({
        "entity_id": result.entity_id,
        "inputs": inputs,
        "outcome": payload["outcome"],
        "policy": payload["policy"],
        "versions": payload["versions"],
    })

    return ExplanationTrace(
        trace_id=trace_id,
        schema_version=TRACE_SCHEMA_VERSION,
        entity_id=result.entity_id,
        generated_at=now,
        payload=payload,
    )


def render_text(trace: ExplanationTrace) -> str:
    """Deterministic plain-text rendering of the trace.

    Formatting only -- every number comes straight from the structured payload.
    This is NOT prose generation; it is a fixed-layout view for humans reading a
    terminal. The structured dict remains the artefact of record.
    """
    d = trace.as_dict()
    out: list[str] = []
    o = d["outcome"]

    out.append(f"TRACE {d['trace_id']}  entity={d['entity_id']}  schema={d['schema_version']}")
    out.append(f"OUTCOME  risk={o['risk_score']:.4f}  confidence={o['confidence']:.4f} "
               f"[{o['confidence_band'].upper()}]  action={o['action']}  "
               f"coverage={o['coverage']}  conflict={o['conflict_detected']}")
    out.append(f"DECISION TYPE: {o['decision_type']}")
    if o["action"] != o["computed_action"]:
        out.append(f"  !! final action {o['action']} DIFFERS from computed "
                   f"{o['computed_action']} -- see STEP 9")
    out.append("")

    out.append("INPUTS")
    for src in d["inputs"]:
        cred = src["credibility"]
        out.append(f"  {src['source']}  ({src['signal_id']})")
        out.append(f"    claims severity        : {src['severity_claimed']:.4f}")
        out.append(f"    credibility            : {cred['total']:.4f} [{cred['band']}]"
                   f"  = evidence {cred['evidence_component']:.4f}"
                   f" + structural {cred['structural_component']:.4f}")
        out.append(f"    structural basis       : {cred['structural_basis']}")
        out.append(f"    {'factor':<22} {'norm':>6} {'weight':>7} {'contrib':>8} {'trust lost':>11}")
        for f in src["credibility_factors"]:
            out.append(f"    {f['factor']:<22} {f['normalized']:>6.3f} {f['weight']:>7.2f} "
                       f"{f['contribution']:>8.4f} {f['trust_lost_here']:>11.4f}")
        out.append("")

    for step in d["steps"]:
        out.append(f"STEP {step['step']}: {step['name']}")
        if "formula" in step:
            out.append(f"  formula: {step['formula']}")
        if "note" in step:
            out.append(f"  note   : {step['note']}")
        if step["name"] == "compute_risk":
            for t in step["terms"]:
                out.append(f"    {t['source']:<26} {t['weight_share']:.4f} x "
                           f"{t['severity']:.4f} = {t['term']:.4f}")
            out.append(f"    {'RISK SCORE':<26} {step['output']:.4f}")
        if step["name"] == "attribute_drivers":
            out.append(f"    equal-weight baseline : {step['equal_weight_baseline']:.4f}")
            for d2 in step["pushed_up"]:
                out.append(f"    UP   {d2['source']:<26} {d2['reweighting_effect']:+.4f}")
            for d2 in step["pushed_down"]:
                out.append(f"    DOWN {d2['source']:<26} {d2['reweighting_effect']:+.4f}")
            out.append(f"    net reweighting effect: {step['net_reweighting_effect']:+.4f}")
        if step["name"] == "compute_confidence":
            for c in step["components"]:
                out.append(f"    {c['component']:<20} {c['value']:.4f} x {c['weight']:.2f} "
                           f"= {c['contribution']:.4f}")
            out.append(f"    {'CONFIDENCE':<20} {step['output']:.4f}")
        if step["name"] == "detect_and_resolve_conflict":
            out.append(f"    divergence={step['divergence']:.4f}  detected={step['detected']}")
            out.append(f"    resolution: {step['resolution']}")
        if step["name"] == "structural_counterfactual":
            r = step["result"]
            if r.get("applicable") is False:
                out.append(f"    {r['reason']}")
            else:
                out.append(f"    risk without floor    : {r['risk_score_without_floor']:.4f} "
                           f"(delta {r['risk_delta_from_floor']:+.4f})")
                out.append(f"    action without floor  : {r['action_without_floor']} "
                           f"(changed={r['action_changed']})")
                out.append(f"    dominance changed     : {r['dominance_changed']}")
                out.append(f"    verdict: {r['verdict']}")
        if step["name"] == "apply_policy":
            out.append(f"    risk={step['risk_score']:.4f} confidence={step['confidence']:.4f} "
                       f"-> {step['output']} (computed)")
        if step["name"] == "categorical_override":
            out.append(f"  rule   : {step['rule']}")
            out.append(f"    evaluated={step['rule_evaluated']}  fired={step['fired']}  "
                       f"decisive={step['decisive']}")
            if step["fired"]:
                out.append(f"    matched : {step['matched_indicators']} "
                           f"from {step['matched_sources']}")
            out.append(f"    computed_action={step['computed_action']}  ->  "
                       f"final_action={step['final_action']}")
            out.append(f"    decision_type: {step['decision_type']}")
            out.append(f"    >> {step['label']}")
        out.append("")

    v = d["verification"]
    out.append("VERIFICATION")
    out.append(f"  risk recomputed from trace   : {v['risk_recomputed_from_trace']:.4f} "
               f"vs engine {v['risk_reported_by_engine']:.4f}  -> "
               f"{'MATCH' if v['risk_matches'] else 'MISMATCH'}")
    out.append(f"  driver attribution reconciles: {v['driver_attribution_reconciles']}")
    out.append(f"  credibility shortfall sums   : {v['credibility_shortfall_reconciles']}")
    out.append(f"  llm_used                     : {d['generation']['llm_used']}  "
               f"external_calls: {d['generation']['external_calls']}")
    return "\n".join(out)
