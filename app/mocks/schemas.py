"""Raw source schemas for the two ingested streams.

These are the *as-received* shapes -- deliberately different from each other,
because in the real system they come from different teams and vendors. The
common normalized schema is introduced later, at the point where something
actually needs to treat them uniformly.

Both carry historical-accuracy fields (`detector_precision_30d`,
`feed_precision_30d`, `feed_false_positive_rate_30d`). That is not decoration:
the PRD requires credibility to be assessed "based on historical accuracy", so
the mock data has to carry the evidence that makes such a judgement possible.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class InternalTransactionSignal(BaseModel):
    """An anomaly flagged by the in-house fraud detector on a transaction."""

    signal_id: str
    source: Literal["internal_transaction_log"] = "internal_transaction_log"
    entity_id: str = Field(description="Account under assessment -- the join key across streams.")

    transaction_id: str
    occurred_at: datetime
    amount: float
    currency: str
    merchant_category: str
    merchant_country: str
    customer_home_country: str
    channel: Literal["web", "mobile", "api", "branch"]

    device_id: str
    ip_address: str
    account_age_days: int

    anomaly_type: str = Field(description="What the detector tripped on, e.g. velocity_spike.")
    anomaly_score: float = Field(ge=0.0, le=1.0, description="Detector suspicion, 0=benign 1=certain fraud.")
    prior_confirmed_fraud_30d: int = Field(ge=0, description="Confirmed fraud events on this account in 30d.")

    detector_version: str
    detector_precision_30d: float = Field(
        ge=0.0, le=1.0,
        description="Share of this detector's alerts confirmed true in the last 30 days.",
    )


class ExternalThreatSignal(BaseModel):
    """An indicator published about an entity by a third-party intelligence feed."""

    signal_id: str
    source: Literal["external_threat_feed"] = "external_threat_feed"
    entity_id: str = Field(description="Account the indicator maps to -- the join key across streams.")

    feed_name: str
    indicator_type: str = Field(description="e.g. mule_account_list, breach_dump, ip_reputation.")
    indicator_value: str
    threat_level: float = Field(ge=0.0, le=1.0, description="Feed's severity assessment.")
    feed_confidence: float = Field(ge=0.0, le=1.0, description="Feed's OWN self-reported confidence (untrusted).")

    observed_at: datetime
    last_verified_at: datetime = Field(description="Drives staleness -- old intel is weaker intel.")
    corroborating_sources: int = Field(ge=0, description="Independent feeds reporting the same indicator.")

    feed_precision_30d: float = Field(
        ge=0.0, le=1.0,
        description="Share of this feed's indicators confirmed true in the last 30 days.",
    )
    feed_false_positive_rate_30d: float = Field(ge=0.0, le=1.0)
    tlp: Literal["white", "green", "amber", "red"] = "amber"
