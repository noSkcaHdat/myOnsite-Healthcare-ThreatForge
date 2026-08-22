"""Fusion -- combine internal and external signals into one risk score.

This is where SEVERITY finally enters the pipeline. Credibility (step 2) asked
"do we trust this source?"; fusion asks "given how alarming each source says
this is, and how much we trust each, what is the unified risk?".

THE RISK FORMULA (judgment call)
================================
A credibility-weighted mean of the severities:

    risk_score = sum(credibility_i * severity_i) / sum(credibility_i)

where severity is `anomaly_score` for internal and `threat_level` for external.

Why a weighted mean rather than max(), or a precedence hierarchy: precedence
("external always wins", "internal always wins") is exactly the brittle rule
that produces the PRD's false positives -- it lets one stream override the other
regardless of whether that stream has any track record. A weighted mean lets an
unreliable source still speak, but only in proportion to how much it has earned.

Consequence, stated plainly: a low-credibility source is NOT silenced. On
ACC-10203 the 0.30-credibility feed still holds ~27% of the vote and pulls the
score up. That is deliberate. Suppression happens through CONFIDENCE and the
escalation gate below, not by secretly crushing the score -- an analyst should
see "moderate risk, low confidence" rather than a confidently low number that
hides a real if unreliable claim.

Alternative considered and rejected: raising credibility to a power (cred**2) to
sharpen the weighting. It would push ACC-10203 from 0.557 down to ~0.480, but
it adds a tuning knob with no evidence behind the exponent, and the PRD forbids
model training so we could not fit one. The escalation gate achieves the same
protection with a rule we can explain to a regulator.

THE CONFIDENCE FORMULA (judgment call)
======================================
    confidence = 0.50*agreement + 0.35*mean_credibility + 0.15*coverage

    agreement        = 1 - |severity_internal - severity_external|
                       (neutral 0.50 when only one source exists -- there is
                       nothing to agree or disagree with, and claiming perfect
                       agreement would inflate confidence dishonestly)
    mean_credibility = arithmetic mean of contributing credibility scores
    coverage         = 1.0 both streams present, 0.60 single-source

Agreement carries the most weight because two independent sources concurring is
the strongest evidence available here. Credibility is next. Coverage is smallest
but non-zero so a single-source verdict cannot reach the top confidence band.

ESCALATION
==========
    ESCALATE  risk >= 0.70 AND confidence >= 0.65
    MONITOR   risk < 0.35
    REVIEW    everything else

Both conditions are required for escalation, per the PRD: "only high-confidence
alerts are escalated to human analysts". A loud claim from an untrustworthy
source lands in REVIEW, not on an analyst's escalation queue.

SINGLE-SOURCE ESCALATION IS NOT A LEAK
======================================
ACC-10390 escalates on one stream alone: an OFAC sanctions hit, no internal
counterpart, risk 0.941 / confidence 0.676. This is correct behaviour, not a
gap in the corroboration requirement.

Sanctions and watchlist hits are categorically different from probabilistic
threat signals. A velocity spike or an IP-reputation hit is a *prediction* --
it says "this looks like fraud", and predictions from a single uncorroborated
source deserve scepticism. A sanctions listing is a *legal fact*: the entity
appears on a government-published list, and the obligation to act on it does
not depend on a second feed agreeing. Waiting for corroboration before acting
on a sanctions match is itself the compliance failure -- exactly the
"regulatory penalties" risk the PRD names.

So the corroboration machinery (conflict detection, coverage penalties, the
confidence gate) is calibrated for probabilistic signals, and a categorical
regulatory signal is expected to clear it on its own strength. It clears here
because the publishing feed earns 0.961 credibility on its own track record:
0.94 precision, 0.03 false-positive rate, 5 corroborating sources, 9h fresh.

HONEST LIMITATION, STATED RATHER THAN IMPLIED: this outcome is currently
EMERGENT, not ENFORCED. Nothing in the code knows that `sanctions_watchlist`
means "categorical". ACC-10390 escalates because its numbers happen to clear
both gates, and a sanctions hit published by a *poor* feed (low precision, no
corroboration) would NOT escalate today. If the intent is that sanctions must
escalate regardless of the publishing feed's track record, that requires an
explicit categorical-indicator bypass on the action gate -- a deliberate rule,
not a side effect of the weights. Flagged here so the distinction between what
is documented and what is enforced stays visible.

THE STRUCTURAL COUNTERFACTUAL
=============================
Internal signals carry a structural first-party credibility floor (see
app/services/credibility.py). That advantage persists into the risk score by
design -- but every result re-runs fusion with the floor removed and reports
whether the outcome would have changed. This makes "external lost on weak
evidence" and "external lost partly because it started behind" mechanically
distinguishable rather than a matter of interpretation.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone

from app.config import Settings, get_settings
from app.mocks.schemas import ExternalThreatSignal, InternalTransactionSignal
from app.services.credibility import CredibilityAssessment, Signal, score_credibility

FUSION_VERSION = "fusion-weighted-mean-1.0.0"


def severity_of(signal: Signal) -> float:
    """The 'how alarming is this' number, whatever the source calls it."""
    if isinstance(signal, InternalTransactionSignal):
        return signal.anomaly_score
    if isinstance(signal, ExternalThreatSignal):
        return signal.threat_level
    raise TypeError(f"no severity mapping for {type(signal).__name__}")


@dataclass(frozen=True)
class SourceContribution:
    """One source's full journey into the fused score."""

    source: str
    signal_id: str
    severity: float
    credibility: float
    evidence_credibility: float     # credibility earned from evidence alone
    structural_credibility: float   # credibility from the first-party floor
    structural_basis: str
    weight_share: float             # this source's share of the total vote
    contribution: float             # weight_share * severity
    assessment: CredibilityAssessment

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "signal_id": self.signal_id,
            "severity_claimed": round(self.severity, 4),
            "credibility": {
                "total": round(self.credibility, 4),
                "evidence_component": round(self.evidence_credibility, 4),
                "structural_component": round(self.structural_credibility, 4),
                "structural_basis": self.structural_basis,
            },
            "weight_share": round(self.weight_share, 4),
            "contribution_to_risk": round(self.contribution, 4),
        }


@dataclass(frozen=True)
class StructuralCounterfactual:
    """What fusion would have produced with the first-party floor removed.

    Answers the reviewer's question directly: did the structural advantage
    actually decide this, or would the evidence alone have decided it anyway?
    """

    risk_score_without_floor: float
    confidence_without_floor: float
    action_without_floor: str
    dominant_source_without_floor: str
    risk_delta: float
    action_changed: bool
    dominance_changed: bool
    verdict: str

    def as_dict(self) -> dict:
        return {
            "risk_score_without_floor": round(self.risk_score_without_floor, 4),
            "confidence_without_floor": round(self.confidence_without_floor, 4),
            "action_without_floor": self.action_without_floor,
            "dominant_source_without_floor": self.dominant_source_without_floor,
            "risk_delta_from_floor": round(self.risk_delta, 4),
            "action_changed": self.action_changed,
            "dominance_changed": self.dominance_changed,
            "verdict": self.verdict,
        }


@dataclass(frozen=True)
class ConfidenceBreakdown:
    agreement: float
    mean_credibility: float
    coverage: float
    w_agreement: float
    w_credibility: float
    w_coverage: float
    total: float

    def as_dict(self) -> dict:
        return {
            "components": [
                {"component": "agreement", "value": round(self.agreement, 4),
                 "weight": self.w_agreement,
                 "contribution": round(self.agreement * self.w_agreement, 4)},
                {"component": "mean_credibility", "value": round(self.mean_credibility, 4),
                 "weight": self.w_credibility,
                 "contribution": round(self.mean_credibility * self.w_credibility, 4)},
                {"component": "coverage", "value": round(self.coverage, 4),
                 "weight": self.w_coverage,
                 "contribution": round(self.coverage * self.w_coverage, 4)},
            ],
            "total": round(self.total, 4),
        }


@dataclass(frozen=True)
class ReconciliationResult:
    """The fused verdict for one entity."""

    entity_id: str
    risk_score: float
    confidence: float
    confidence_band: str
    action: str
    conflict_detected: bool
    conflict_divergence: float
    conflict_resolution: str
    dominant_source: str
    coverage: str
    contributions: tuple[SourceContribution, ...]
    confidence_breakdown: ConfidenceBreakdown
    structural_counterfactual: StructuralCounterfactual | None
    fusion_version: str
    evaluated_at: datetime

    def as_dict(self) -> dict:
        return {
            "entity_id": self.entity_id,
            "risk_score": round(self.risk_score, 4),
            "confidence": round(self.confidence, 4),
            "confidence_band": self.confidence_band,
            "action": self.action,
            "coverage": self.coverage,
            "conflict": {
                "detected": self.conflict_detected,
                "divergence": round(self.conflict_divergence, 4),
                "resolution": self.conflict_resolution,
                "dominant_source": self.dominant_source,
            },
            "contributions": [c.as_dict() for c in self.contributions],
            "confidence_breakdown": self.confidence_breakdown.as_dict(),
            "structural_counterfactual": (
                self.structural_counterfactual.as_dict()
                if self.structural_counterfactual else None
            ),
            "fusion_version": self.fusion_version,
            "evaluated_at": self.evaluated_at.isoformat(),
        }


def _confidence_band(value: float, settings: Settings) -> str:
    if value >= settings.cred_band_high:
        return "high"
    if value >= settings.cred_band_moderate:
        return "moderate"
    return "low"


def _action(risk: float, confidence: float, settings: Settings) -> str:
    if risk >= settings.fusion_escalate_risk and confidence >= settings.fusion_escalate_confidence:
        return "ESCALATE"
    if risk < settings.fusion_monitor_risk:
        return "MONITOR"
    return "REVIEW"


def _core(
    assessments: list[tuple[Signal, CredibilityAssessment]], settings: Settings
) -> tuple[float, float, str, list[float]]:
    """Shared maths: returns (risk, confidence, dominant_source, weight_shares).

    Factored out so the structural counterfactual runs the identical code path
    with different credibility inputs -- no risk of the two drifting apart.
    """
    creds = [a.score for _, a in assessments]
    sevs = [severity_of(s) for s, _ in assessments]
    total_cred = sum(creds)

    if total_cred <= 0:
        # Degenerate: nothing is trustworthy. Fall back to an unweighted mean
        # rather than dividing by zero, and let confidence collapse.
        shares = [1.0 / len(assessments)] * len(assessments)
        risk = sum(sevs) / len(sevs)
    else:
        shares = [c / total_cred for c in creds]
        risk = sum(c * s for c, s in zip(creds, sevs)) / total_cred

    if len(assessments) >= 2:
        agreement = 1.0 - abs(sevs[0] - sevs[1])
        coverage = 1.0
    else:
        agreement = settings.fusion_single_source_agreement
        coverage = settings.fusion_single_source_coverage

    mean_cred = sum(creds) / len(creds)
    confidence = (
        settings.fusion_w_agreement * agreement
        + settings.fusion_w_credibility * mean_cred
        + settings.fusion_w_coverage * coverage
    )
    confidence = max(0.0, min(1.0, confidence))

    dominant_idx = max(range(len(creds)), key=lambda i: creds[i])
    dominant = assessments[dominant_idx][1].source

    return risk, confidence, dominant, shares


def _strip_structural(assessment: CredibilityAssessment) -> CredibilityAssessment:
    """Rebuild an assessment as if the first-party floor were zero."""
    stripped_factors = tuple(
        replace(f, structural_normalized=0.0) for f in assessment.factors
    )
    return replace(
        assessment,
        score=round(sum(f.contribution for f in stripped_factors), 4),
        factors=stripped_factors,
    )


def fuse(
    internal: InternalTransactionSignal | None,
    external: ExternalThreatSignal | None,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> ReconciliationResult:
    """Reconcile the two streams for one entity into a single risk verdict.

    Either side may be None -- a missing counterpart is a normal condition, not
    an error. The result records reduced coverage and lower confidence.
    """
    settings = settings or get_settings()
    now = now or datetime.now(timezone.utc)

    if internal is None and external is None:
        raise ValueError("fuse() requires at least one signal")

    entity_id = internal.entity_id if internal else external.entity_id  # type: ignore[union-attr]

    pairs: list[tuple[Signal, CredibilityAssessment]] = []
    if internal is not None:
        pairs.append((internal, score_credibility(internal, settings, now)))
    if external is not None:
        pairs.append((external, score_credibility(external, settings, now)))

    risk, confidence, dominant, shares = _core(pairs, settings)

    contributions = tuple(
        SourceContribution(
            source=assessment.source,
            signal_id=assessment.signal_id,
            severity=severity_of(signal),
            credibility=assessment.score,
            evidence_credibility=assessment.evidence_score,
            structural_credibility=assessment.structural_uplift,
            structural_basis=assessment.structural_basis,
            weight_share=share,
            contribution=share * severity_of(signal),
            assessment=assessment,
        )
        for (signal, assessment), share in zip(pairs, shares)
    )

    # --- conflict detection & resolution ---------------------------------
    if len(pairs) >= 2:
        divergence = abs(severity_of(pairs[0][0]) - severity_of(pairs[1][0]))
        conflict = divergence >= settings.fusion_conflict_threshold
        coverage_label = "both_streams"
        if conflict:
            winner = max(contributions, key=lambda c: c.credibility)
            loser = min(contributions, key=lambda c: c.credibility)
            resolution = (
                f"{winner.source} carried the higher credibility "
                f"({winner.credibility:.3f} vs {loser.credibility:.3f}) and so held "
                f"{winner.weight_share:.1%} of the weighted vote; the fused score sits "
                f"nearer its claim of {winner.severity:.3f} than the "
                f"{loser.severity:.3f} asserted by {loser.source}."
            )
        else:
            resolution = (
                f"no conflict: severities differ by only {divergence:.3f}, "
                f"below the {settings.fusion_conflict_threshold:.2f} threshold."
            )
    else:
        divergence = 0.0
        conflict = False
        present = pairs[0][1].source
        coverage_label = "internal_only" if internal is not None else "external_only"
        resolution = (
            f"single-source assessment: only {present} reported on this entity, "
            f"so no cross-stream conflict could be evaluated. Confidence is capped "
            f"via the coverage term."
        )

    # --- structural counterfactual ---------------------------------------
    counterfactual = None
    has_structural = any(c.structural_credibility > 0 for c in contributions)
    if has_structural:
        stripped = [(sig, _strip_structural(a)) for sig, a in pairs]
        cf_risk, cf_conf, cf_dominant, _ = _core(stripped, settings)
        cf_action = _action(cf_risk, cf_conf, settings)
        this_action = _action(risk, confidence, settings)

        action_changed = cf_action != this_action
        dominance_changed = cf_dominant != dominant

        if not action_changed and not dominance_changed:
            verdict = (
                "structural floor did NOT decide this outcome -- removing it leaves "
                "the same dominant source and the same action. The result rests on "
                "evidence."
            )
        elif dominance_changed:
            verdict = (
                f"structural floor DID decide this outcome -- without it, "
                f"{cf_dominant} would dominate instead of {dominant}. The internal "
                f"signal won partly because it started ahead, not on evidence alone."
            )
        else:
            verdict = (
                f"structural floor changed the action ({cf_action} -> {this_action}) "
                f"without changing which source dominates. Borderline case: the head "
                f"start moved it across a threshold."
            )

        counterfactual = StructuralCounterfactual(
            risk_score_without_floor=cf_risk,
            confidence_without_floor=cf_conf,
            action_without_floor=cf_action,
            dominant_source_without_floor=cf_dominant,
            risk_delta=risk - cf_risk,
            action_changed=action_changed,
            dominance_changed=dominance_changed,
            verdict=verdict,
        )

    return ReconciliationResult(
        entity_id=entity_id,
        risk_score=round(risk, 4),
        confidence=round(confidence, 4),
        confidence_band=_confidence_band(confidence, settings),
        action=_action(risk, confidence, settings),
        conflict_detected=conflict,
        conflict_divergence=round(divergence, 4),
        conflict_resolution=resolution,
        dominant_source=dominant,
        coverage=coverage_label,
        contributions=contributions,
        confidence_breakdown=ConfidenceBreakdown(
            agreement=(1.0 - divergence) if len(pairs) >= 2 else settings.fusion_single_source_agreement,
            mean_credibility=sum(a.score for _, a in pairs) / len(pairs),
            coverage=1.0 if len(pairs) >= 2 else settings.fusion_single_source_coverage,
            w_agreement=settings.fusion_w_agreement,
            w_credibility=settings.fusion_w_credibility,
            w_coverage=settings.fusion_w_coverage,
            total=round(confidence, 4),
        ),
        structural_counterfactual=counterfactual,
        fusion_version=FUSION_VERSION,
        evaluated_at=now,
    )
