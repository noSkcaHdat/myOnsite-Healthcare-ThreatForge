"""Step 2 test: score every mock signal standalone, no API involved.

Run:
    .venv/Scripts/python.exe scripts/test_credibility.py
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.mocks.generators import generate_mock_dataset, scenario_labels  # noqa: E402
from app.services.credibility import score_credibility  # noqa: E402

NOW = datetime.now(timezone.utc)


def severity_of(signal) -> float:
    """The 'how alarming' number -- shown ONLY to demonstrate credibility ignores it."""
    return getattr(signal, "anomaly_score", None) or getattr(signal, "threat_level", 0.0)


def print_breakdown(assessment, signal) -> None:
    print(f"  signal      : {assessment.signal_id}  ({assessment.source})")
    print(f"  claimed sev : {severity_of(signal):.3f}   <-- NOT an input to credibility")
    print(f"  {'factor':<22} {'evidence':<52} {'norm':>6} {'x weight':>9} {'= contrib':>10}")
    print(f"  {'-' * 102}")
    for f in assessment.factors:
        print(f"  {f.name:<22} {f.raw_evidence:<52} {f.normalized:>6.3f} "
              f"{f.weight:>9.2f} {f.contribution:>10.4f}")
    print(f"  {'-' * 102}")
    print(f"  {'CREDIBILITY':<22} {'':<52} {'':>6} {'':>9} {assessment.score:>10.4f}"
          f"   [{assessment.band.upper()}]")


def main() -> None:
    data = generate_mock_dataset(seed=42, now=NOW)
    internal = data["internal_transaction_logs"]
    external = data["external_threat_feeds"]
    labels = scenario_labels()

    by_id = {s.signal_id: s for s in internal + external}
    assessments = {s.signal_id: score_credibility(s, now=NOW) for s in internal + external}

    # ---------------------------------------------------------------
    print("=" * 106)
    print("HEADLINE PROOF -- ACC-10203: loudest external claim in the dataset, lowest credibility")
    print("=" * 106)
    trap = next(s for s in external if s.entity_id == "ACC-10203")
    print(f"\n{labels['ACC-10203']}\n")
    print_breakdown(assessments[trap.signal_id], trap)

    trap_internal = next(s for s in internal if s.entity_id == "ACC-10203")
    print()
    print_breakdown(assessments[trap_internal.signal_id], trap_internal)

    ext_score = assessments[trap.signal_id].score
    int_score = assessments[trap_internal.signal_id].score
    print()
    print(f"  RESULT: external claims {trap.threat_level:.3f} threat but earns only "
          f"{ext_score:.3f} credibility;")
    print(f"          internal claims {trap_internal.anomaly_score:.3f} and earns "
          f"{int_score:.3f}. The calm, credible")
    print(f"          source outranks the loud, unreliable one by "
          f"{int_score - ext_score:+.3f}. Not circular.")

    # ---------------------------------------------------------------
    print()
    print("=" * 106)
    print("CONTRAST -- ACC-10041: same stream, nearly identical claim (0.916), opposite credibility")
    print("=" * 106)
    good = next(s for s in external if s.entity_id == "ACC-10041")
    print()
    print_breakdown(assessments[good.signal_id], good)
    print()
    print(f"  Claims differ by only {abs(good.threat_level - trap.threat_level):.3f} "
          f"({trap.threat_level:.3f} vs {good.threat_level:.3f}),")
    print(f"  but credibility differs by {abs(assessments[good.signal_id].score - ext_score):.3f} "
          f"({ext_score:.3f} vs {assessments[good.signal_id].score:.3f}).")
    print("  Severity is not driving the score -- the evidence fields are.")

    # ---------------------------------------------------------------
    print()
    print("=" * 106)
    print("ALL 14 SIGNALS")
    print("=" * 106)
    print(f"{'entity_id':<12} {'source':<26} {'claim':>6} {'cred':>6} {'band':<10} "
          f"{'track':>6} {'fp':>6} {'corrob':>7} {'fresh':>6}")
    print("-" * 106)
    for sid, a in sorted(assessments.items(), key=lambda kv: (kv[1].entity_id, kv[1].source)):
        sig = by_id[sid]
        fv = {f.name: f.normalized for f in a.factors}
        print(f"{a.entity_id:<12} {a.source:<26} {severity_of(sig):>6.3f} {a.score:>6.3f} "
              f"{a.band:<10} {fv['track_record']:>6.3f} {fv['false_positive_rate']:>6.3f} "
              f"{fv['corroboration']:>7.3f} {fv['freshness']:>6.3f}")

    # ---------------------------------------------------------------
    print()
    print("=" * 106)
    print("NON-CIRCULARITY CHECKS")
    print("=" * 106)

    # 1. Static: the module must not reference the severity fields at all.
    src = (Path(__file__).resolve().parents[1] / "app" / "services" / "credibility.py").read_text()
    code_lines = [
        ln for ln in src.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    body = "\n".join(code_lines)
    # strip the module docstring, which legitimately discusses these names
    body = body.split('"""', 2)[-1] if body.count('"""') >= 2 else body
    reads_severity = ("signal.anomaly_score" in body) or ("signal.threat_level" in body)
    print(f"  [{'FAIL' if reads_severity else 'PASS'}] credibility.py never reads "
          f"signal.anomaly_score / signal.threat_level")

    # 2. Dynamic: mutate ONLY the severity, score must not move.
    loud = trap.model_copy(update={"threat_level": 0.999})
    quiet = trap.model_copy(update={"threat_level": 0.001})
    s_loud = score_credibility(loud, now=NOW).score
    s_quiet = score_credibility(quiet, now=NOW).score
    print(f"  [{'PASS' if s_loud == s_quiet == ext_score else 'FAIL'}] "
          f"threat_level 0.001 -> {s_quiet:.4f}, 0.999 -> {s_loud:.4f} "
          f"(unchanged at {ext_score:.4f})")

    # 3. Dynamic: mutate each evidence field, score MUST move.
    checks = [
        ("feed_precision_30d", {"feed_precision_30d": 0.95}),
        ("feed_false_positive_rate_30d", {"feed_false_positive_rate_30d": 0.02}),
        ("corroborating_sources", {"corroborating_sources": 5}),
        ("last_verified_at (staleness)", {"last_verified_at": NOW}),
    ]
    for label, update in checks:
        moved = score_credibility(trap.model_copy(update=update), now=NOW).score
        delta = moved - ext_score
        print(f"  [{'PASS' if abs(delta) > 1e-9 else 'FAIL'}] improving {label:<30} "
              f"-> {moved:.4f} ({delta:+.4f})")

    # 4. Feed self-reported confidence must be ignored.
    boasted = score_credibility(trap.model_copy(update={"feed_confidence": 0.01}), now=NOW).score
    print(f"  [{'PASS' if boasted == ext_score else 'FAIL'}] feed's self-reported "
          f"feed_confidence ignored (0.95 -> 0.01 leaves {boasted:.4f})")

    # 5. Weights sum to 1.0 and every score is in range.
    wsum = sum(f.weight for f in assessments[trap.signal_id].factors)
    in_range = all(0.0 <= a.score <= 1.0 for a in assessments.values())
    print(f"  [{'PASS' if abs(wsum - 1.0) < 1e-9 else 'FAIL'}] factor weights sum to {wsum:.4f}")
    print(f"  [{'PASS' if in_range else 'FAIL'}] all 14 scores within 0.0..1.0")


if __name__ == "__main__":
    main()
