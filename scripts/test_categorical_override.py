"""Test the categorical override: decisive, redundant, and not-applicable.

The interesting case is a sanctions hit published by a LOW-QUALITY feed, where
the weighted pipeline would not escalate. That is the case the rule exists for,
and the case that proves it is enforced rather than emergent.

Run:
    .venv/Scripts/python.exe scripts/test_categorical_override.py
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.mocks.generators import generate_mock_dataset  # noqa: E402
from app.services.explain import build_trace, render_text  # noqa: E402
from app.services.fusion import fuse  # noqa: E402

NOW = datetime.now(timezone.utc)


def main() -> None:
    data = generate_mock_dataset(seed=42, now=NOW)
    internal = {s.entity_id: s for s in data["internal_transaction_logs"]}
    external = {s.entity_id: s for s in data["external_threat_feeds"]}

    # -----------------------------------------------------------------
    # CASE A: sanctions hit from a HIGH-quality feed. The weighted pipeline
    # already escalates, so the rule fires but changes nothing -> REDUNDANT.
    # -----------------------------------------------------------------
    print("=" * 100)
    print("CASE A -- sanctions hit, HIGH-quality feed (rule fires, but redundant)")
    print("=" * 100)
    a = fuse(None, external["ACC-10390"], now=NOW)
    ov = a.categorical_override
    print(f"  computed_action = {a.computed_action}   final_action = {a.action}")
    print(f"  fired={ov.fired}  decisive={ov.decisive}")
    print(f"  >> {ov.label}")

    # -----------------------------------------------------------------
    # CASE B: the same sanctions indicator from a DEGRADED feed -- poor
    # precision, high FP rate, zero corroboration, badly stale. Credibility
    # collapses, the weighted pipeline declines to escalate, and the rule has
    # to carry the decision on its own -> DECISIVE.
    # -----------------------------------------------------------------
    print()
    print("=" * 100)
    print("CASE B -- SAME sanctions indicator, DEGRADED feed (rule is decisive)")
    print("=" * 100)
    degraded = external["ACC-10390"].model_copy(update={
        "feed_name": "UnknownSanctionsMirror-Beta",
        "feed_precision_30d": 0.38,
        "feed_false_positive_rate_30d": 0.51,
        "corroborating_sources": 0,
        "last_verified_at": NOW - timedelta(hours=400),
        "threat_level": 0.62,
    })
    b = fuse(None, degraded, now=NOW)
    ov_b = b.categorical_override
    print(f"  feed credibility = {b.contributions[0].credibility:.4f} "
          f"[{b.contributions[0].assessment.band}]")
    print(f"  risk_score = {b.risk_score:.4f}   confidence = {b.confidence:.4f}")
    print(f"  computed_action = {b.computed_action}   final_action = {b.action}")
    print(f"  fired={ov_b.fired}  decisive={ov_b.decisive}")
    print(f"  >> {ov_b.label}")
    print()
    print("  NOTE: risk_score and confidence are UNCHANGED by the override --")
    print(f"        they still report the evidence honestly ({b.risk_score:.4f} / "
          f"{b.confidence:.4f}).")
    print("        Only the action was forced. The weighted verdict stays visible.")

    # -----------------------------------------------------------------
    # CASE C: no categorical indicator anywhere -> rule evaluated, not fired.
    # -----------------------------------------------------------------
    print()
    print("=" * 100)
    print("CASE C -- no categorical indicator (rule evaluated, does not fire)")
    print("=" * 100)
    c = fuse(internal["ACC-10203"], external["ACC-10203"], now=NOW)
    ov_c = c.categorical_override
    print(f"  computed_action = {c.computed_action}   final_action = {c.action}")
    print(f"  evaluated={ov_c.rule_evaluated}  fired={ov_c.fired}  decisive={ov_c.decisive}")
    print(f"  >> {ov_c.label}")

    # -----------------------------------------------------------------
    print()
    print("=" * 100)
    print("FULL TRACE FOR CASE B -- step 9 as it appears to a reviewer")
    print("=" * 100)
    trace_b = build_trace(b, now=NOW)
    text = render_text(trace_b)
    # Split on the heading including its colon -- the header line legitimately
    # contains the phrase "see STEP 9", which a bare split would match first.
    head = text.split("STEP 1:")[0]
    step8 = "STEP 8:" + text.split("STEP 8:")[1].split("STEP 9:")[0]
    step9 = "STEP 9:" + text.split("STEP 9:")[1].split("VERIFICATION")[0]
    print()
    print(head.split("INPUTS")[0].rstrip())
    print()
    print(step8.rstrip())
    print()
    print(step9.rstrip())

    # -----------------------------------------------------------------
    print()
    print("=" * 100)
    print("CHECKS")
    print("=" * 100)
    checks = [
        ("A: rule fired on a high-quality sanctions hit", ov.fired),
        ("A: correctly reported REDUNDANT, not decisive", not ov.decisive),
        ("A: label says the outcome is evidence-driven", "REDUNDANT" in ov.label),
        ("B: degraded feed credibility collapsed below 0.5",
         b.contributions[0].credibility < 0.5),
        ("B: weighted pipeline did NOT escalate on its own",
         b.computed_action != "ESCALATE"),
        ("B: final action forced to ESCALATE", b.action == "ESCALATE"),
        ("B: reported as DECISIVE", ov_b.decisive),
        ("B: label carries the required wording",
         "ESCALATED VIA CATEGORICAL OVERRIDE" in ov_b.label
         and "bypassing credibility weighting" in ov_b.label),
        ("B: label states RULE-BASED, NOT COMPUTED",
         "RULE-BASED, NOT COMPUTED" in ov_b.label),
        ("B: risk_score untouched by the override (still evidence-honest)",
         b.risk_score == round(b.contributions[0].severity, 4)),
        ("C: rule evaluated even though it did not fire", ov_c.rule_evaluated),
        ("C: did not fire, not decisive", not ov_c.fired and not ov_c.decisive),
        ("C: computed action preserved", c.action == c.computed_action),
        ("trace step 9 exists and is distinct",
         any(s["name"] == "categorical_override" for s in trace_b.payload["steps"])),
        ("trace outcome labels decision_type RULE_BASED for case B",
         trace_b.payload["outcome"]["decision_type"].startswith("RULE_BASED")),
        ("trace for case C labels decision_type COMPUTED",
         build_trace(c, now=NOW).payload["outcome"]["decision_type"].startswith("COMPUTED")),
    ]
    for label, ok in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")

    # -----------------------------------------------------------------
    print()
    print("=" * 100)
    print("ALL 8 ENTITIES -- computed vs final")
    print("=" * 100)
    print(f"{'entity':<12} {'risk':>7} {'conf':>7} {'computed':<10} {'final':<10} "
          f"{'fired':<7} {'decisive':<9} {'decision type':<12}")
    print("-" * 100)
    for eid in sorted(set(internal) | set(external)):
        r = fuse(internal.get(eid), external.get(eid), now=NOW)
        o = r.categorical_override
        dt = "RULE_BASED" if o.decisive else "COMPUTED"
        print(f"{eid:<12} {r.risk_score:>7.3f} {r.confidence:>7.3f} {r.computed_action:<10} "
              f"{r.action:<10} {str(o.fired):<7} {str(o.decisive):<9} {dt:<12}")


if __name__ == "__main__":
    main()
