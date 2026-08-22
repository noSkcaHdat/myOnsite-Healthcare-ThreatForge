"""Step 5 test: the audit log.

Writes to logs/test_audit.jsonl (a file this test owns) so the real
logs/audit.jsonl is never touched.

Run:
    .venv/Scripts/python.exe scripts/test_audit.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.mocks.generators import generate_mock_dataset  # noqa: E402
from app.services.audit import AuditLog, verify_record  # noqa: E402
from app.services.explain import build_trace  # noqa: E402
from app.services.fusion import fuse  # noqa: E402

NOW = datetime.now(timezone.utc)
LOG_PATH = Path(__file__).resolve().parents[1] / "logs" / "test_audit.jsonl"


def main() -> None:
    # Start from a clean slate -- this file belongs to the test.
    if LOG_PATH.exists():
        LOG_PATH.unlink()

    data = generate_mock_dataset(seed=42, now=NOW)
    internal = {s.entity_id: s for s in data["internal_transaction_logs"]}
    external = {s.entity_id: s for s in data["external_threat_feeds"]}

    # A degraded sanctions feed -> the categorical override fires DECISIVELY.
    degraded = external["ACC-10390"].model_copy(update={
        "feed_name": "UnknownSanctionsMirror-Beta",
        "feed_precision_30d": 0.38,
        "feed_false_positive_rate_30d": 0.51,
        "corroborating_sources": 0,
        "last_verified_at": NOW - timedelta(hours=400),
        "threat_level": 0.62,
    })

    cases = [
        ("ACC-10041", internal["ACC-10041"], external["ACC-10041"]),   # agreement
        ("ACC-10203", internal["ACC-10203"], external["ACC-10203"]),   # credibility trap
        ("ACC-10112", internal["ACC-10112"], external["ACC-10112"]),   # conflict
        ("ACC-10390 (degraded)", None, degraded),                      # override decisive
    ]

    log = AuditLog(LOG_PATH)

    print("=" * 100)
    print("RUN 1 -- four fusions, each appended")
    print("=" * 100)
    standalone_traces = {}
    for label, i_sig, e_sig in cases:
        result = fuse(i_sig, e_sig, now=NOW)
        trace = build_trace(result, now=NOW)
        standalone_traces[label] = trace
        w = log.append_decision(result, trace, now=NOW)
        print(f"  {label:<22} trace_id={w.trace_id}  {w.record_type:<12} "
              f"occurrence={w.occurrence}  action={result.action:<9} "
              f"({'RULE_BASED' if result.categorical_override.decisive else 'COMPUTED'})")

    print()
    print(f"  total lines in log : {log.count()}")
    print(f"  decision records   : {len(log.decisions())}")

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("RUN 2 -- identical inputs re-run (idempotency)")
    print("=" * 100)
    for label, i_sig, e_sig in cases:
        result = fuse(i_sig, e_sig, now=NOW)
        trace = build_trace(result, now=NOW)
        w = log.append_decision(result, trace, now=NOW)
        print(f"  {label:<22} trace_id={w.trace_id}  {w.record_type:<22} "
              f"occurrence={w.occurrence}")

    print()
    print(f"  total lines in log : {log.count()}   (4 decisions + 4 duplicate notes)")
    print(f"  decision records   : {len(log.decisions())}   <-- still 4, not 8")

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("TRACE_ID MATCH CHECK -- does the log agree with the standalone step-4 trace?")
    print("=" * 100)
    all_match = True
    for label, _, _ in cases:
        standalone = standalone_traces[label]
        stored = log.find_by_trace_id(standalone.trace_id)
        found = stored is not None
        # Compare the FULL trace payload, not just the id.
        identical = found and json.dumps(stored["trace"], sort_keys=True, default=str) == \
            json.dumps(standalone.as_dict(), sort_keys=True, default=str)
        all_match = all_match and identical
        print(f"  {label:<22} standalone={standalone.trace_id}  "
              f"in_log={'yes' if found else 'NO'}  full_trace_identical={identical}")
    print()
    print(f"  [{'PASS' if all_match else 'FAIL'}] audit log is not diverging from the "
          f"traces that generated it")

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("INDEPENDENT VERIFICATION -- recomputed from the log file alone")
    print("=" * 100)
    print("  (verify_record() does not import fusion; it recomputes from stored numbers)")
    print()
    print(f"  {'trace_id':<20} {'recomputed':>11} {'stored':>9} {'ok':>5}  problems")
    print("  " + "-" * 78)
    all_ok = True
    for rec in log.decisions():
        v = verify_record(rec)
        all_ok = all_ok and v["ok"]
        print(f"  {v['trace_id']:<20} {v['recomputed_risk']:>11.4f} {v['stored_risk']:>9.4f} "
              f"{str(v['ok']):>5}  {v['problems'] or '-'}")

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("RAW LOG FILE -- first 240 chars of each line (real JSONL, one object per line)")
    print("=" * 100)
    with LOG_PATH.open("r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            print(f"  [{n}] ({len(line)} bytes) {line[:240]}...")

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("ONE FULL RECORD, EXPANDED -- ACC-10203 (structure, trace elided for length)")
    print("=" * 100)
    rec = log.find_by_trace_id(standalone_traces["ACC-10203"].trace_id)
    shallow = {k: v for k, v in rec.items() if k != "trace"}
    print(json.dumps(shallow, indent=2, sort_keys=True))
    print(f"  \"trace\": <full step-4 trace, {len(json.dumps(rec['trace'], default=str))} bytes, "
          f"{len(rec['trace']['steps'])} steps: "
          f"{[s['name'] for s in rec['trace']['steps']]}>")

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("CHECKS")
    print("=" * 100)
    decisions = log.decisions()
    all_records = log.read_all()
    dupes = [r for r in all_records if r["record_type"] == "duplicate_observation"]
    trap_rec = log.find_by_trace_id(standalone_traces["ACC-10203"].trace_id)
    override_rec = log.find_by_trace_id(standalone_traces["ACC-10390 (degraded)"].trace_id)

    checks = [
        ("4 fusions produced exactly 4 decision records", len(decisions) == 4),
        ("re-running the same 4 added 0 new decision records", len(decisions) == 4),
        ("repeats recorded as duplicate_observation, not dropped", len(dupes) == 4),
        ("total lines = 8 (4 decisions + 4 duplicate notes)", len(all_records) == 8),
        ("every line is valid standalone JSON", all(isinstance(r, dict) for r in all_records)),
        ("no pretty-printing: every record is one line",
         LOG_PATH.read_text(encoding="utf-8").count("\n") == len(all_records)),
        ("trace_ids in log match standalone traces", all_match),
        ("stored traces carry all 9 steps",
         all(len(r["trace"]["steps"]) == 9 for r in decisions)),
        ("stored traces retain their self-verification block",
         all(r["trace"]["verification"]["risk_matches"] for r in decisions)),
        ("independent re-verification passes for every record", all_ok),
        ("ACC-10203 stored with conflict flagged",
         trap_rec["conflict_detected"] is True),
        ("categorical override case stored as RULE_BASED",
         override_rec["decision_type"] == "RULE_BASED"),
        ("categorical override case records computed != final",
         override_rec["computed_action"] == "REVIEW"
         and override_rec["final_action"] == "ESCALATE"),
        ("override step present in the stored trace",
         any(s["name"] == "categorical_override"
             for s in override_rec["trace"]["steps"])),
        ("append-only: no record was rewritten (occurrence 1 intact)",
         all(r["occurrence"] == 1 for r in decisions)),
    ]
    for label, ok in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")

    print()
    size = LOG_PATH.stat().st_size
    print(f"  log file: {LOG_PATH.relative_to(Path.cwd()) if LOG_PATH.is_relative_to(Path.cwd()) else LOG_PATH}")
    print(f"  size: {size:,} bytes for {len(all_records)} records "
          f"(~{size // max(len(decisions), 1):,} bytes per full decision)")


if __name__ == "__main__":
    main()
