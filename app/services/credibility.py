"""Credibility scoring -- how much do we trust this signal's claim?

WHAT THIS DELIBERATELY DOES NOT READ
====================================
This module never looks at `anomaly_score` or `threat_level`.

Credibility answers "how much do we trust the source making this claim?", which
is a different question from "how alarming is the claim?". If credibility read
the threat level, a loud source would be trusted *because* it was loud, and the
whole reconciliation would be circular -- it would reproduce exactly the false
positives the PRD is complaining about. Severity enters the pipeline later, in
fusion (step 3), where credibility is applied as a *weight* on it.

The practical consequence is visible in ACC-10203: a feed screaming 0.933 threat
scores LOW credibility, because its track record, corroboration and freshness are
all bad. Nothing about the score cares how loud it was.

THE FORMULA (a judgment call -- documented so it can be argued with)
===================================================================
Four factors, each normalized to 0..1 where 1 = maximally credible, combined as
a weighted sum. Weights live in env config and must sum to 1.0.

  1. track_record        w=0.40  historical precision of this source over 30d
  2. false_positive      w=0.25  1 - false-positive rate over 30d
  3. corroboration       w=0.20  independent sources reporting the same thing
  4. freshness           w=0.15  linear decay since last verification

  credibility = sum(factor_value * factor_weight)

Why these weights: track record is the single best predictor of whether this
source is right again, so it takes the largest share. False-positive rate is
weighted next because the PRD's stated problem is false positives specifically.
Corroboration is real but gameable (feeds resell each other), so it gets less.
Freshness matters least in absolute terms but is the factor that saves us from
stale intel, so it is not zero. These are defensible, not derived -- there is no
labelled dataset here to fit them on, and the PRD forbids model training.

KNOWN OVERLAP, ACCEPTED DELIBERATELY
====================================
`precision` and `false_positive_rate` are correlated by construction -- a source
with poor precision usually has a high FP rate. Weighting both double-counts
that shared signal. This is intentional: a source that is *both* imprecise and
noisy is worse than one that is merely imprecise, and we want that compounding
to show up. Flagging it explicitly because a reviewer will spot the correlation
and should see it was a decision, not an oversight.

EARNED VS STRUCTURAL -- AN EXPLICIT POLICY DECISION
===================================================
Internal signals receive a `first_party_floor` (default 0.50) on the
corroboration factor; external signals start at zero and must earn it. This
gives internal signals a structural head start of up to 0.10 credibility
(0.50 floor x 0.20 corroboration weight) before any evidence is considered.

DECISION: the advantage PERSISTS into the final risk_score. It is not
normalized away in fusion.

Reasoning: first-party observation genuinely is more trustworthy by default.
We watched the transaction happen on our own rails; a threat feed is relaying
a claim we cannot independently verify. That asymmetry is real, and it is the
PRD's own framing -- the stated problem is external feeds driving false
positives. Normalizing it away would mean pretending an unverifiable third-party
assertion deserves the same prior as our own telemetry, which is the mistake
that produced the false positives in the first place.

CONDITION: because it persists, it must never be invisible. Every factor
carries `earned_normalized` and `structural_normalized` separately, every
assessment exposes `evidence_score` and `structural_uplift`, and fusion runs a
counterfactual with the floor removed. A reviewer can therefore always
distinguish:

    "external lost because its evidence was weak"        (evidence gap)
    "external lost partly because it started behind"     (structural gap)

Note the floor is progressively displaced as real corroboration arrives -- a
first-party signal with 3+ prior confirmed frauds rests on the floor barely at
all, while one with none rests on it entirely. The split shows which case
you are looking at.

PER-SOURCE ADAPTERS
===================
The two streams carry different field names for the same underlying evidence, so
each source has a small extractor that maps its raw fields onto the four common
factors. Adding a third stream later means adding one extractor, not touching
the scoring maths.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from app.config import Settings, get_settings
from app.mocks.schemas import ExternalThreatSignal, InternalTransactionSignal

MODEL_VERSION = "credibility-rules-1.0.0"

Signal = InternalTransactionSignal | ExternalThreatSignal


@dataclass(frozen=True)
class CredibilityFactor:
    """One factor's journey from raw evidence to its share of the final score.

    Split into two components so the structural first-party advantage never
    hides inside an aggregate number (see EARNED VS STRUCTURAL below):

      earned      -- what this signal proved with its own evidence
      structural  -- what it received for being first-party, before proving anything
    """

    name: str
    raw_evidence: str          # the actual field values behind this factor
    earned_normalized: float   # 0..1 from evidence alone
    structural_normalized: float  # 0..1 uplift from the first-party floor
    weight: float

    @property
    def normalized(self) -> float:
        return _clamp01(self.earned_normalized + self.structural_normalized)

    @property
    def earned_contribution(self) -> float:
        return self.earned_normalized * self.weight

    @property
    def structural_contribution(self) -> float:
        return self.structural_normalized * self.weight

    @property
    def contribution(self) -> float:
        return self.normalized * self.weight

    def as_dict(self) -> dict:
        return {
            "factor": self.name,
            "raw_evidence": self.raw_evidence,
            "normalized": round(self.normalized, 4),
            "earned_normalized": round(self.earned_normalized, 4),
            "structural_normalized": round(self.structural_normalized, 4),
            "weight": round(self.weight, 4),
            "contribution": round(self.contribution, 4),
            "earned_contribution": round(self.earned_contribution, 4),
            "structural_contribution": round(self.structural_contribution, 4),
        }


@dataclass(frozen=True)
class CredibilityAssessment:
    """Result of scoring one signal. Carries its own breakdown so that the
    explainability trace (step 4) can be assembled without re-deriving anything.

    `score` is always `evidence_score + structural_uplift`. Fusion reports both
    separately so a reviewer can tell "this source won on evidence" apart from
    "this source won partly because it started ahead".
    """

    signal_id: str
    source: str
    entity_id: str
    score: float
    band: str
    factors: tuple[CredibilityFactor, ...]
    model_version: str = MODEL_VERSION

    @property
    def evidence_score(self) -> float:
        """Credibility earned from evidence alone, with the structural floor removed."""
        return round(sum(f.earned_contribution for f in self.factors), 4)

    @property
    def structural_uplift(self) -> float:
        """Credibility granted for being first-party, before any evidence."""
        return round(sum(f.structural_contribution for f in self.factors), 4)

    @property
    def structural_basis(self) -> str:
        if self.structural_uplift <= 0.0:
            return "none (third-party source earns corroboration from zero)"
        return "first_party_observation (floor applied to corroboration factor)"

    def as_dict(self) -> dict:
        return {
            "signal_id": self.signal_id,
            "source": self.source,
            "entity_id": self.entity_id,
            "credibility_score": round(self.score, 4),
            "evidence_score": self.evidence_score,
            "structural_uplift": self.structural_uplift,
            "structural_basis": self.structural_basis,
            "band": self.band,
            "model_version": self.model_version,
            "factors": [f.as_dict() for f in self.factors],
        }


# ---------------------------------------------------------------------------
# Normalizers -- shared maths, applied to whatever the extractors hand over.
# ---------------------------------------------------------------------------

def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def _freshness(age_hours: float, horizon_hours: float) -> float:
    """Linear decay: fresh intel = 1.0, intel older than the horizon = 0.0.

    Linear rather than exponential purely for explainability -- an analyst can
    read "41h of a 168h horizon, so 0.76" off the trace without a calculator.
    """
    if horizon_hours <= 0:
        return 1.0
    return _clamp01(1.0 - (age_hours / horizon_hours))


def _corroboration(sources: float, target: float, floor: float = 0.0) -> tuple[float, float]:
    """Saturating credit for independent confirmation, split earned vs structural.

    Returns (earned, structural) where:
        earned     = sources / target, saturating at 1.0
        structural = floor * (1 - earned)

    The two sum to `floor + (1 - floor) * earned`, i.e. the floor lifts the
    baseline but is progressively displaced as real corroboration arrives. That
    is the intended shape: a first-party signal with genuine corroborating
    evidence is barely relying on the floor at all, while one with none is
    resting on it entirely -- and the split makes which case you are in visible.
    """
    if target <= 0:
        return 1.0, 0.0
    earned = _clamp01(sources / target)
    structural = floor * (1.0 - earned)
    return earned, structural


def _age_hours(since: datetime, now: datetime) -> float:
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    return max(0.0, (now - since).total_seconds() / 3600.0)


# ---------------------------------------------------------------------------
# Per-source extractors: raw fields -> the four common factors.
# ---------------------------------------------------------------------------

def _factors_internal(
    signal: InternalTransactionSignal, settings: Settings, now: datetime
) -> tuple[CredibilityFactor, ...]:
    # The internal detector publishes precision but not an explicit FP rate;
    # for a precision-style metric the complement is the standard reading.
    implied_fp = 1.0 - signal.detector_precision_30d

    # First-party telemetry is self-corroborating: we observed the transaction
    # directly rather than being told about it. Prior confirmed fraud on the
    # same account adds evidence on top of that floor. This is the ONLY place
    # the structural internal advantage enters the system.
    earned_corrob, structural_corrob = _corroboration(
        sources=signal.prior_confirmed_fraud_30d,
        target=settings.cred_corroboration_target,
        floor=settings.cred_first_party_floor,
    )

    age_h = _age_hours(signal.occurred_at, now)
    freshness = _freshness(age_h, settings.cred_freshness_horizon_hours)

    return (
        CredibilityFactor(
            name="track_record",
            raw_evidence=f"detector_precision_30d={signal.detector_precision_30d:.2f} "
                         f"({signal.detector_version})",
            earned_normalized=_clamp01(signal.detector_precision_30d),
            structural_normalized=0.0,
            weight=settings.cred_w_track_record,
        ),
        CredibilityFactor(
            name="false_positive_rate",
            raw_evidence=f"implied_fp_rate={implied_fp:.2f} (1 - detector_precision_30d)",
            earned_normalized=_clamp01(1.0 - implied_fp),
            structural_normalized=0.0,
            weight=settings.cred_w_false_positive,
        ),
        CredibilityFactor(
            name="corroboration",
            raw_evidence=f"prior_confirmed_fraud_30d={signal.prior_confirmed_fraud_30d} "
                         f"of {settings.cred_corroboration_target:.0f} needed "
                         f"(+ first_party_floor={settings.cred_first_party_floor:.2f})",
            earned_normalized=earned_corrob,
            structural_normalized=structural_corrob,
            weight=settings.cred_w_corroboration,
        ),
        CredibilityFactor(
            name="freshness",
            raw_evidence=f"observed {age_h:.1f}h ago vs "
                         f"{settings.cred_freshness_horizon_hours:.0f}h horizon",
            earned_normalized=freshness,
            structural_normalized=0.0,
            weight=settings.cred_w_freshness,
        ),
    )


def _factors_external(
    signal: ExternalThreatSignal, settings: Settings, now: datetime
) -> tuple[CredibilityFactor, ...]:
    # NOTE: signal.feed_confidence (the feed's OWN self-reported confidence) is
    # deliberately NOT used. A feed asserting it is confident is marketing, not
    # evidence -- ACC-10203 self-reports 0.95 confidence on a 41%-precision feed.
    # We score feeds on their measured behaviour, not their self-assessment.
    # floor=0.0: third-party claims earn corroboration, they do not start with it.
    earned_corrob, structural_corrob = _corroboration(
        sources=signal.corroborating_sources,
        target=settings.cred_corroboration_target,
        floor=0.0,
    )

    age_h = _age_hours(signal.last_verified_at, now)
    freshness = _freshness(age_h, settings.cred_freshness_horizon_hours)
    fp_normalized = _clamp01(1.0 - signal.feed_false_positive_rate_30d)

    return (
        CredibilityFactor(
            name="track_record",
            raw_evidence=f"feed_precision_30d={signal.feed_precision_30d:.2f} "
                         f"({signal.feed_name})",
            earned_normalized=_clamp01(signal.feed_precision_30d),
            structural_normalized=0.0,
            weight=settings.cred_w_track_record,
        ),
        CredibilityFactor(
            name="false_positive_rate",
            raw_evidence=f"feed_false_positive_rate_30d={signal.feed_false_positive_rate_30d:.2f}",
            earned_normalized=fp_normalized,
            structural_normalized=0.0,
            weight=settings.cred_w_false_positive,
        ),
        CredibilityFactor(
            name="corroboration",
            raw_evidence=f"corroborating_sources={signal.corroborating_sources} "
                         f"of {settings.cred_corroboration_target:.0f} needed "
                         f"(no first-party floor: third-party source)",
            earned_normalized=earned_corrob,
            structural_normalized=structural_corrob,
            weight=settings.cred_w_corroboration,
        ),
        CredibilityFactor(
            name="freshness",
            raw_evidence=f"last_verified {age_h:.1f}h ago vs "
                         f"{settings.cred_freshness_horizon_hours:.0f}h horizon",
            earned_normalized=freshness,
            structural_normalized=0.0,
            weight=settings.cred_w_freshness,
        ),
    )


def _band(score: float, settings: Settings) -> str:
    if score >= settings.cred_band_high:
        return "high"
    if score >= settings.cred_band_moderate:
        return "moderate"
    return "low"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def score_credibility(
    signal: Signal,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> CredibilityAssessment:
    """Score one signal from either stream. Returns the score plus its breakdown.

    `now` is injectable so tests and audit replays are deterministic rather than
    depending on wall-clock drift between the call and the assertion.
    """
    settings = settings or get_settings()
    now = now or datetime.now(timezone.utc)

    if isinstance(signal, InternalTransactionSignal):
        factors = _factors_internal(signal, settings, now)
    elif isinstance(signal, ExternalThreatSignal):
        factors = _factors_external(signal, settings, now)
    else:  # pragma: no cover - guards against a new stream being added silently
        raise TypeError(f"no credibility extractor registered for {type(signal).__name__}")

    score = _clamp01(sum(f.contribution for f in factors))

    return CredibilityAssessment(
        signal_id=signal.signal_id,
        source=signal.source,
        entity_id=signal.entity_id,
        score=round(score, 4),
        band=_band(score, settings),
        factors=factors,
    )


def get_credibility_score(
    signal: Signal,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> float:
    """Thin convenience wrapper returning just the 0..1 score.

    Fusion uses `score_credibility` instead, because it needs the factor
    breakdown for the explainability trace.
    """
    return score_credibility(signal, settings, now).score
