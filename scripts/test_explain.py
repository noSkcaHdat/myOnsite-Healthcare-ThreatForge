"""Step 4 test: the explainability trace, rendered for the conflicting case.

Run:
    .venv/Scripts/python.exe scripts/test_explain.py
    .venv/Scripts/python.exe scripts/test_explain.py --json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.mocks.generators import generate_mock_dataset, scenario_labels  # noqa: E402
from app.services.explain import build_trace, render_text  # noqa: E402
from app.services.fusion import fuse  # noqa: E402

NOW = datetime.now(timezone.utc)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true", help="dump the raw structured trace")
    args = parser.parse_args()

    data = generate_mock_dataset(seed=42, now=NOW)
    internal = {s.entity_id: s for s in data["internal_transaction_logs"]}
    external = {s.entity_id: s for s in data["external_threat_feeds"]}
    labels = scenario_labels()

    def trace_for(eid: str):
        r = fuse(internal.get(eid), external.get(eid), now=NOW)
        return r, build_trace(r, now=NOW)

    # ---------------------------------------------------------------
    print("=" * 100)
    print("CONFLICTING CASE FROM STEP 3 -- ACC-10203")
    print(labels["ACC-10203"])
    print("=" * 100)
    result, trace = trace_for("ACC-10203")
    print()
    print(render_text(trace))

    if args.json:
        print()
        print("=" * 100)
        print("RAW STRUCTURED TRACE (the artefact of record)")
        print("=" * 100)
        print(json.dumps(trace.as_dict(), indent=2, default=str))

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("TRACE PROPERTY CHECKS")
    print("=" * 100)

    d = trace.as_dict()
    v = d["verification"]

    # 1. Self-verification
    print(f"  [{'PASS' if v['risk_matches'] else 'FAIL'}] trace recomputes the engine's "
          f"risk score ({v['risk_recomputed_from_trace']:.4f} vs "
          f"{v['risk_reported_by_engine']:.4f})")
    print(f"  [{'PASS' if v['driver_attribution_reconciles'] else 'FAIL'}] driver effects sum "
          f"exactly to (risk - equal-weight baseline)")
    print(f"  [{'PASS' if v['credibility_shortfall_reconciles'] else 'FAIL'}] per-source trust "
          f"shortfall sums exactly to (1 - credibility)")
    for s in v["credibility_shortfall_detail"]:
        print(f"           {s['source']:<26} lost {s['sum_trust_lost']:.4f} "
              f"vs expected {s['expected_1_minus_credibility']:.4f}")

    # 2. Determinism: rebuild from an independent fuse() call
    r2 = fuse(internal["ACC-10203"], external["ACC-10203"], now=NOW)
    t2 = build_trace(r2, now=NOW)
    same_id = t2.trace_id == trace.trace_id
    same_payload = json.dumps(t2.payload, sort_keys=True, default=str) == \
        json.dumps(trace.payload, sort_keys=True, default=str)
    print(f"  [{'PASS' if same_id else 'FAIL'}] trace_id is deterministic "
          f"({trace.trace_id} == {t2.trace_id})")
    print(f"  [{'PASS' if same_payload else 'FAIL'}] full payload is byte-identical on rebuild")

    # 3. trace_id ignores wall-clock but reacts to substance
    t3 = build_trace(r2, now=NOW.replace(year=NOW.year + 1))
    print(f"  [{'PASS' if t3.trace_id == trace.trace_id else 'FAIL'}] trace_id unchanged when "
          f"only the timestamp differs")
    other_result, other_trace = trace_for("ACC-10041")
    print(f"  [{'PASS' if other_trace.trace_id != trace.trace_id else 'FAIL'}] a different "
          f"decision produces a different trace_id ({other_trace.trace_id})")

    # 4. No gen-ai on the path
    gen = d["generation"]
    print(f"  [{'PASS' if gen['llm_used'] is False else 'FAIL'}] llm_used == False")
    print(f"  [{'PASS' if gen['external_calls'] == 0 else 'FAIL'}] external_calls == 0")
    # Check real imports via the AST -- grepping source text gives false hits on
    # prose (the module docstring literally says "opens no sockets").
    import ast
    explain_path = Path(__file__).resolve().parents[1] / "app" / "services" / "explain.py"
    tree = ast.parse(explain_path.read_text())
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    banned = {"anthropic", "openai", "requests", "httpx", "urllib", "urllib3",
              "aiohttp", "socket", "http", "google", "boto3", "cohere"}
    hits = sorted(imported & banned)
    print(f"  [{'PASS' if not hits else 'FAIL'}] explain.py imports no network/LLM client"
          f"{'' if not hits else ' -- found ' + str(hits)}")
    print(f"           actual imports: {sorted(imported)}")

    # 5. Structured, not prose
    print(f"  [{'PASS' if isinstance(d, dict) else 'FAIL'}] trace is a structured dict, "
          f"JSON-serializable ({len(json.dumps(d, default=str))} bytes)")
    print(f"           top-level keys: {sorted(k for k in d if k != 'steps')}")
    print(f"           steps recorded: {[s['name'] for s in d['steps']]}")

    # 6. Speed
    reps = 200
    t0 = time.perf_counter()
    for _ in range(reps):
        build_trace(r2, now=NOW)
    per_call_ms = (time.perf_counter() - t0) * 1000 / reps
    print(f"  [{'PASS' if per_call_ms < 5 else 'FAIL'}] trace build is fast: "
          f"{per_call_ms:.3f} ms/call over {reps} runs")

    # ---------------------------------------------------------------
    print()
    print("=" * 100)
    print("SAME TRACE, OTHER CASES -- headline lines only")
    print("=" * 100)
    for eid in sorted(set(internal) | set(external)):
        r, t = trace_for(eid)
        step4 = next(s for s in t.payload["steps"] if s["name"] == "attribute_drivers")
        up = ", ".join(f"{x['source'].split('_')[0]} {x['reweighting_effect']:+.3f}"
                       for x in step4["pushed_up"]) or "-"
        down = ", ".join(f"{x['source'].split('_')[0]} {x['reweighting_effect']:+.3f}"
                         for x in step4["pushed_down"]) or "-"
        print(f"  {eid}  {t.trace_id}  risk={r.risk_score:.3f} {r.action:<9} "
              f"baseline={step4['equal_weight_baseline']:.3f}  UP[{up}]  DOWN[{down}]")


if __name__ == "__main__":
    main()
