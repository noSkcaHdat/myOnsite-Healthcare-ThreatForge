"""Mock generators for the two ingested streams.

Design decision -- scenario-driven, not purely random.
--------------------------------------------------------------------
Pure randomness produces data that is realistic in shape but useless for
demonstrating reconciliation: you cannot show conflict resolution if you cannot
guarantee a conflict exists. So the dataset is built from a fixed scenario
table (agree-high, agree-low, internal-only-hot, external-only-hot, stale-feed,
etc.) with *seeded* jitter layered on top of the numbers.

That gives both properties we need:
  - reproducible: same seed produces byte-identical scores, so demos and tests
    are stable and a reviewer can rerun exactly what we showed.
  - realistic: amounts, scores and metadata vary rather than being round numbers.

Two entities deliberately appear in only ONE stream. Real reconciliation has to
cope with a missing counterpart, and building that case into the fixtures now
means the fusion logic gets tested against it rather than assuming pairs.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from app.mocks.schemas import ExternalThreatSignal, InternalTransactionSignal

# --------------------------------------------------------------------------
# Scenario table. Each row is one entity and what each stream says about it.
# Either side may be None, to model a missing counterpart.
# --------------------------------------------------------------------------
SCENARIOS: tuple[dict, ...] = (
    {
        "entity_id": "ACC-10041",
        "label": "AGREE-HIGH: both streams say confirmed mule account",
        "internal": dict(
            anomaly_type="velocity_spike", anomaly_score=0.91, amount=8_940.00,
            merchant_category="crypto_exchange", merchant_country="RO",
            customer_home_country="US", channel="api", account_age_days=17,
            prior_confirmed_fraud_30d=2, detector_precision_30d=0.88,
        ),
        "external": dict(
            feed_name="FinCERT-Aggregator", indicator_type="mule_account_list",
            indicator_value="ACC-10041", threat_level=0.93, feed_confidence=0.90,
            corroborating_sources=4, staleness_hours=3,
            feed_precision_30d=0.86, feed_false_positive_rate_30d=0.09, tlp="red",
        ),
    },
    {
        "entity_id": "ACC-10087",
        "label": "AGREE-LOW: routine activity, clean externally -- should NOT escalate",
        "internal": dict(
            anomaly_type="minor_amount_deviation", anomaly_score=0.14, amount=62.40,
            merchant_category="grocery", merchant_country="US",
            customer_home_country="US", channel="mobile", account_age_days=1_840,
            prior_confirmed_fraud_30d=0, detector_precision_30d=0.81,
        ),
        "external": dict(
            feed_name="OpenThreatExchange", indicator_type="ip_reputation",
            indicator_value="24.19.44.7", threat_level=0.08, feed_confidence=0.72,
            corroborating_sources=1, staleness_hours=20,
            feed_precision_30d=0.69, feed_false_positive_rate_30d=0.26, tlp="green",
        ),
    },
    {
        "entity_id": "ACC-10112",
        "label": "CONFLICT: internal HOT (0.87) vs external CLEAN (0.11)",
        "internal": dict(
            anomaly_type="geo_velocity_impossible", anomaly_score=0.87, amount=3_275.50,
            merchant_category="electronics", merchant_country="SG",
            customer_home_country="US", channel="web", account_age_days=402,
            prior_confirmed_fraud_30d=1, detector_precision_30d=0.84,
        ),
        "external": dict(
            feed_name="OpenThreatExchange", indicator_type="ip_reputation",
            indicator_value="203.0.113.88", threat_level=0.11, feed_confidence=0.65,
            corroborating_sources=0, staleness_hours=41,
            feed_precision_30d=0.64, feed_false_positive_rate_30d=0.31, tlp="green",
        ),
    },
    {
        "entity_id": "ACC-10156",
        "label": "CONFLICT (inverted): internal CALM (0.19) vs external HOT (0.89) breach dump",
        "internal": dict(
            anomaly_type="none_material", anomaly_score=0.19, amount=149.99,
            merchant_category="subscription_saas", merchant_country="US",
            customer_home_country="US", channel="web", account_age_days=967,
            prior_confirmed_fraud_30d=0, detector_precision_30d=0.83,
        ),
        "external": dict(
            feed_name="FinCERT-Aggregator", indicator_type="breach_dump",
            indicator_value="sha256:9f2c...a41d", threat_level=0.89, feed_confidence=0.87,
            corroborating_sources=3, staleness_hours=6,
            feed_precision_30d=0.85, feed_false_positive_rate_30d=0.11, tlp="amber",
        ),
    },
    {
        "entity_id": "ACC-10203",
        "label": "CREDIBILITY TRAP: external screams 0.94 but feed is STALE + 47pct FP rate",
        "internal": dict(
            anomaly_type="amount_outlier", anomaly_score=0.44, amount=1_120.00,
            merchant_category="travel", merchant_country="MX",
            customer_home_country="US", channel="mobile", account_age_days=2_310,
            prior_confirmed_fraud_30d=0, detector_precision_30d=0.87,
        ),
        "external": dict(
            feed_name="DarkPoolWatch-Beta", indicator_type="paste_site_mention",
            indicator_value="paste.example/9931", threat_level=0.94, feed_confidence=0.95,
            corroborating_sources=0, staleness_hours=340,
            feed_precision_30d=0.41, feed_false_positive_rate_30d=0.47, tlp="white",
        ),
    },
    {
        "entity_id": "ACC-10298",
        "label": "AGREE-MODERATE: both mid-range, genuinely ambiguous",
        "internal": dict(
            anomaly_type="new_device_high_value", anomaly_score=0.58, amount=2_040.75,
            merchant_category="jewelry", merchant_country="US",
            customer_home_country="US", channel="web", account_age_days=88,
            prior_confirmed_fraud_30d=0, detector_precision_30d=0.79,
        ),
        "external": dict(
            feed_name="FinCERT-Aggregator", indicator_type="device_fingerprint",
            indicator_value="fp:8823ac71", threat_level=0.61, feed_confidence=0.74,
            corroborating_sources=2, staleness_hours=14,
            feed_precision_30d=0.80, feed_false_positive_rate_30d=0.17, tlp="amber",
        ),
    },
    {
        "entity_id": "ACC-10334",
        "label": "INTERNAL ONLY: no external counterpart exists",
        "internal": dict(
            anomaly_type="velocity_spike", anomaly_score=0.73, amount=5_600.00,
            merchant_category="money_transfer", merchant_country="NG",
            customer_home_country="US", channel="api", account_age_days=34,
            prior_confirmed_fraud_30d=1, detector_precision_30d=0.86,
        ),
        "external": None,
    },
    {
        "entity_id": "ACC-10390",
        "label": "EXTERNAL ONLY: sanctions hit, no internal transaction anomaly",
        "internal": None,
        "external": dict(
            feed_name="SanctionsWatch-Gov", indicator_type="sanctions_watchlist",
            indicator_value="OFAC-SDN-44182", threat_level=0.96, feed_confidence=0.98,
            corroborating_sources=5, staleness_hours=9,
            feed_precision_30d=0.94, feed_false_positive_rate_30d=0.03, tlp="red",
        ),
    },
)

_SOURCE_IPS = ("198.51.100.23", "203.0.113.88", "192.0.2.145", "24.19.44.7", "198.51.100.77")


def _jitter(rng: random.Random, value: float, spread: float, lo: float = 0.0, hi: float = 1.0) -> float:
    """Nudge a score without letting it cross out of its scenario's intent."""
    return round(min(hi, max(lo, value + rng.uniform(-spread, spread))), 4)


def generate_internal_transaction_logs(
    seed: int = 42, now: datetime | None = None
) -> list[InternalTransactionSignal]:
    """Produce the internal transaction-anomaly stream (one record per scenario)."""
    rng = random.Random(seed)
    now = now or datetime.now(timezone.utc)
    out: list[InternalTransactionSignal] = []

    for idx, scenario in enumerate(SCENARIOS):
        spec = scenario["internal"]
        if spec is None:
            continue
        out.append(
            InternalTransactionSignal(
                signal_id=f"itl-{rng.getrandbits(32):08x}",
                entity_id=scenario["entity_id"],
                transaction_id=f"TXN-{rng.getrandbits(28):07X}",
                occurred_at=now - timedelta(minutes=rng.randint(2, 90)),
                amount=round(spec["amount"] * rng.uniform(0.97, 1.03), 2),
                currency="USD",
                merchant_category=spec["merchant_category"],
                merchant_country=spec["merchant_country"],
                customer_home_country=spec["customer_home_country"],
                channel=spec["channel"],
                device_id=f"dev-{rng.getrandbits(24):06x}",
                ip_address=_SOURCE_IPS[idx % len(_SOURCE_IPS)],
                account_age_days=spec["account_age_days"],
                anomaly_type=spec["anomaly_type"],
                anomaly_score=_jitter(rng, spec["anomaly_score"], 0.02),
                prior_confirmed_fraud_30d=spec["prior_confirmed_fraud_30d"],
                detector_version="fraud-detector-2.4.1",
                detector_precision_30d=spec["detector_precision_30d"],
            )
        )
    return out


def generate_external_threat_feed(
    seed: int = 42, now: datetime | None = None
) -> list[ExternalThreatSignal]:
    """Produce the external threat-intelligence stream (one record per scenario)."""
    # Offset the seed so the two streams do not draw an identical random sequence.
    rng = random.Random(seed + 1_000)
    now = now or datetime.now(timezone.utc)
    out: list[ExternalThreatSignal] = []

    for scenario in SCENARIOS:
        spec = scenario["external"]
        if spec is None:
            continue
        staleness = timedelta(hours=spec["staleness_hours"])
        out.append(
            ExternalThreatSignal(
                signal_id=f"etf-{rng.getrandbits(32):08x}",
                entity_id=scenario["entity_id"],
                feed_name=spec["feed_name"],
                indicator_type=spec["indicator_type"],
                indicator_value=spec["indicator_value"],
                threat_level=_jitter(rng, spec["threat_level"], 0.02),
                feed_confidence=spec["feed_confidence"],
                observed_at=now - staleness - timedelta(hours=rng.randint(1, 5)),
                last_verified_at=now - staleness,
                corroborating_sources=spec["corroborating_sources"],
                feed_precision_30d=spec["feed_precision_30d"],
                feed_false_positive_rate_30d=spec["feed_false_positive_rate_30d"],
                tlp=spec["tlp"],
            )
        )
    return out


def generate_mock_dataset(seed: int = 42, now: datetime | None = None) -> dict[str, list]:
    """Both streams, generated from one consistent point in time."""
    now = now or datetime.now(timezone.utc)
    return {
        "internal_transaction_logs": generate_internal_transaction_logs(seed, now),
        "external_threat_feeds": generate_external_threat_feed(seed, now),
    }


def load_entity_signals(
    entity_id: str, seed: int = 42, now: datetime | None = None
) -> tuple[InternalTransactionSignal | None, ExternalThreatSignal | None]:
    """Fetch the mocked signal pair for one entity.

    Stands in for what would be a stream/queue read in production. Returns
    (None, None) for an unknown entity so the caller can decide the status code
    rather than having an exception thrown at it.
    """
    data = generate_mock_dataset(seed=seed, now=now)
    internal = next((s for s in data["internal_transaction_logs"]
                     if s.entity_id == entity_id), None)
    external = next((s for s in data["external_threat_feeds"]
                     if s.entity_id == entity_id), None)
    return internal, external


def known_entity_ids() -> list[str]:
    """Every entity the mocked streams can serve."""
    return sorted({s["entity_id"] for s in SCENARIOS})


def scenario_labels() -> dict[str, str]:
    """Maps entity_id to its human label. Demo/debug aid; scoring never reads this."""
    return {s["entity_id"]: s["label"] for s in SCENARIOS}
