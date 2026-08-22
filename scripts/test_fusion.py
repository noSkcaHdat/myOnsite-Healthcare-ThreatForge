"""Step 3 test: fusion on the agreement case and the conflict cases.

Run:
    .venv/Scripts/python.exe scripts/test_fusion.py
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.mocks.generators import generate_mock_dataset, scenario_labels  # noqa: E402
from app.services.fusion import fuse  # noqa: E402

NOW = datetime.now(timezone.utc)


def show(result, label: str) -> None:
    print()
    print("=" * 104)
    print(label)
    print("=" * 104)
    print(f"{result.entity_id}   risk_score={result.risk_score:.4f}   "
          f"confidence={result.confidence:.4f} [{result.confidence_band.upper()}]   "
          f"action={result.action}")
    print()

    print(f"  {'source':<26} {'claims':>7} {'evidence':>9} {'struct':>7} {'=cred':>7} "
          f"{'vote':>7} {'contrib':>8}")
    print(f"  {'-' * 96}")
    for c in result.contributions:
        print(f"  {c.source:<26} {c.severity:>7.3f} {c.evidence_credibility:>9.4f} "
              f"{c.structural_credibility:>7.4f} {c.credibility:>7.4f} "
              f"{c.weight_share:>6.1%} {c.contribution:>8.4f}")
    print(f"  {'-' * 96}")
    print(f"  {'RISK SCORE':<26} {'':>7} {'':>9} {'':>7} {'':>7} {'':>7} "
          f"{result.risk_score:>8.4f}")

    print()
    print(f"  CONFIDENCE = {result.confidence:.4f}")
    for comp in result.confidence_breakdown.as_dict()["components"]:
        print(f"    {comp['component']:<20} {comp['value']:>7.4f} x {comp['weight']:.2f} "
              f"= {comp['contribution']:.4f}")

    print()
    print(f"  CONFLICT   : detected={result.conflict_detected}  "
          f"divergence={result.conflict_divergence:.4f}  coverage={result.coverage}")
    print(f"  RESOLUTION : {result.conflict_resolution}")

    cf = result.structural_counterfactual
    print()
    if cf is None:
        print("  STRUCTURAL : no first-party floor in play (external-only assessment).")
    else:
        print(f"  STRUCTURAL COUNTERFACTUAL (floor removed):")
        print(f"    risk {result.risk_score:.4f} -> {cf.risk_score_without_floor:.4f} "
              f"({cf.risk_delta:+.4f})")
        print(f"    action {result.action} -> {cf.action_without_floor} "
              f"(changed={cf.action_changed})")
        print(f"    dominant {result.dominant_source} -> {cf.dominant_source_without_floor} "
              f"(changed={cf.dominance_changed})")
        print(f"    VERDICT: {cf.verdict}")


def main() -> None:
    data = generate_mock_dataset(seed=42, now=NOW)
    internal = {s.entity_id: s for s in data["internal_transaction_logs"]}
    external = {s.entity_id: s for s in data["external_threat_feeds"]}
    labels = scenario_labels()

    def run(entity_id: str):
        return fuse(internal.get(entity_id), external.get(entity_id), now=NOW)

    show(run("ACC-10041"), f"CLEAR AGREEMENT -- {labels['ACC-10041']}")
    show(run("ACC-10203"), f"CONFLICT (the credibility trap) -- {labels['ACC-10203']}")
    show(run("ACC-10112"), f"CONFLICT -- {labels['ACC-10112']}")
    show(run("ACC-10156"), f"CONFLICT (inverted) -- {labels['ACC-10156']}")

    # -----------------------------------------------------------------
    print()
    print("=" * 104)
    print("ALL 8 ENTITIES")
    print("=" * 104)
    print(f"{'entity':<12} {'int_sev':>8} {'ext_sev':>8} {'diverge':>8} {'conflict':>9} "
          f"{'risk':>7} {'conf':>7} {'band':<10} {'action':<9} {'coverage':<15}")
    print("-" * 104)
    all_ids = sorted(set(internal) | set(external))
    results = {}
    for eid in all_ids:
        r = run(eid)
        results[eid] = r
        i_sev = f"{internal[eid].anomaly_score:.3f}" if eid in internal else "  --  "
        e_sev = f"{external[eid].threat_level:.3f}" if eid in external else "  --  "
        print(f"{eid:<12} {i_sev:>8} {e_sev:>8} {r.conflict_divergence:>8.3f} "
              f"{str(r.conflict_detected):>9} {r.risk_score:>7.3f} {r.confidence:>7.3f} "
              f"{r.confidence_band:<10} {r.action:<9} {r.coverage:<15}")

    # -----------------------------------------------------------------
    print()
    print("=" * 104)
    print("SANITY CHECKS")
    print("=" * 104)

    agree, trap = results["ACC-10041"], results["ACC-10203"]

    checks = [
        ("agreement case scores higher risk than the trap",
         agree.risk_score > trap.risk_score),
        ("agreement case scores higher confidence than the trap",
         agree.confidence > trap.confidence),
        ("agreement case ESCALATEs", agree.action == "ESCALATE"),
        ("trap does NOT escalate despite a 0.933 external claim",
         trap.action != "ESCALATE"),
        ("trap risk sits below the loud external claim (0.933)",
         trap.risk_score < 0.933),
        ("trap conflict was detected", trap.conflict_detected),
        ("agreement case flagged no conflict", not agree.conflict_detected),
        ("benign case (ACC-10087) is MONITOR", results["ACC-10087"].action == "MONITOR"),
        ("single-source cases carry reduced coverage",
         results["ACC-10334"].coverage == "internal_only"
         and results["ACC-10390"].coverage == "external_only"),
        ("every risk_score within 0..1",
         all(0.0 <= r.risk_score <= 1.0 for r in results.values())),
        ("every confidence within 0..1",
         all(0.0 <= r.confidence <= 1.0 for r in results.values())),
    ]
    for label, ok in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")

    print()
    print("  Naive strategies on ACC-10203, for comparison:")
    ext = external["ACC-10203"]
    intl = internal["ACC-10203"]
    print(f"    take max severity          -> {max(ext.threat_level, intl.anomaly_score):.3f}  "
          f"(would ESCALATE a 41%-precision feed)")
    print(f"    external-precedence rule   -> {ext.threat_level:.3f}  (would ESCALATE)")
    print(f"    unweighted mean            -> {(ext.threat_level + intl.anomaly_score) / 2:.3f}")
    print(f"    credibility-weighted (ours)-> {trap.risk_score:.3f}  -> {trap.action}")

    # -----------------------------------------------------------------
    print()
    print("=" * 104)
    print("STRUCTURAL FLOOR: did it decide any outcome?")
    print("=" * 104)
    print(f"{'entity':<12} {'risk':>7} {'no-floor':>9} {'delta':>8} {'action':<9} "
          f"{'no-floor':<9} {'decided by floor?':<20}")
    print("-" * 104)
    for eid in all_ids:
        r = results[eid]
        cf = r.structural_counterfactual
        if cf is None:
            print(f"{eid:<12} {r.risk_score:>7.3f} {'n/a':>9} {'n/a':>8} {r.action:<9} "
                  f"{'n/a':<9} {'no floor in play':<20}")
            continue
        decided = "YES" if (cf.action_changed or cf.dominance_changed) else "no (evidence)"
        print(f"{eid:<12} {r.risk_score:>7.3f} {cf.risk_score_without_floor:>9.3f} "
              f"{cf.risk_delta:>+8.3f} {r.action:<9} {cf.action_without_floor:<9} {decided:<20}")


if __name__ == "__main__":
    main()
