"""Step 7: latency and concurrency against the running service.

Every request carries the bearer token, so the numbers reflect the real
deployed shape including auth -- not a pre-auth measurement.

PRD targets:
  * end-to-end latency < 2 seconds
  * 10 concurrent requests without degradation

KNOWN RESULT: THE 3x DEGRADATION CHECK IS MARGINAL ON A SINGLE WORKER
=====================================================================
The assertion is left strict on purpose. Measured across repeat runs:

    1 worker :  2.94x, 3.21x, 3.27x   -- straddles the 3.0 threshold, so this
                                         check flaps between PASS and FAIL
    4 workers:  0.67x                 -- passes with a wide margin

Treat a single-worker FAIL here as expected noise around a real effect, not as
a regression. A flapping result at 1 worker IS the finding: the service is at
the edge of serializing under concurrent load in that configuration.

The cause is NOT the audit-log lock -- running with AUDIT_ENABLED=false gave the
same 3.27x, which ruled that out. It is CPU-bound work under the GIL: each
response serializes roughly 8.7KB of explanation JSON, and one uvicorn worker
does that strictly one request at a time. Extra workers are separate processes,
so they do not share a GIL and the contention disappears.

The threshold was deliberately NOT loosened to make this go green. A test that
is tuned until it passes stops being a measurement. Failing here is the test
correctly reporting that a single worker serializes CPU-bound work -- run the
service with `--workers 4` and it passes.

Absolute latency was never at risk either way: the worst single request across
70 was 63ms against a 2000ms budget (3.2%).

COLD-START ANOMALY, OBSERVED ONCE
=================================
On the first 4-worker launch a single request took 30,017ms -- the client
timeout in this script. It did not reproduce on retest (33.57ms max). Most
likely Windows spawning four worker processes on first touch. Warm the service
with one request before any live demo.

Run (server must already be up):
    .venv/Scripts/python.exe scripts/test_latency.py
    .venv/Scripts/python.exe scripts/test_latency.py --base-url http://127.0.0.1:8000

    # the 4-worker configuration this test passes cleanly under:
    uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

BUDGET_MS = 2000.0


def load_token() -> str:
    """Read the token from the environment, falling back to .env."""
    token = os.getenv("API_BEARER_TOKEN")
    if token:
        return token
    env = Path(__file__).resolve().parents[1] / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("API_BEARER_TOKEN="):
                return line.split("=", 1)[1].strip()
    return ""


def post(base_url: str, token: str, entity_id: str, timeout: float = 30.0) -> dict:
    """One authenticated reconcile call. Returns timing + outcome."""
    body = json.dumps({"entity_id": entity_id}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/v1/reconcile",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read()
            elapsed_ms = (time.perf_counter() - started) * 1000
            data = json.loads(payload)
            return {
                "ok": True,
                "status": resp.status,
                "client_ms": elapsed_ms,
                "server_ms": float(resp.headers.get("X-Process-Time-Ms", "nan")),
                "bytes": len(payload),
                "entity_id": data.get("entity_id"),
                "risk_score": data.get("risk_score"),
                "action": data.get("action"),
                "trace_id": data.get("trace_id"),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "client_ms": (time.perf_counter() - started) * 1000,
                "server_ms": float("nan"), "bytes": 0, "entity_id": entity_id,
                "risk_score": None, "action": None, "trace_id": None,
                "error": f"HTTP {exc.code}"}
    except Exception as exc:  # noqa: BLE001 - any failure is a failed request
        return {"ok": False, "status": 0, "client_ms": (time.perf_counter() - started) * 1000,
                "server_ms": float("nan"), "bytes": 0, "entity_id": entity_id,
                "risk_score": None, "action": None, "trace_id": None,
                "error": f"{type(exc).__name__}: {exc}"}


def summarize(label: str, results: list[dict]) -> dict:
    times = [r["client_ms"] for r in results]
    server = [r["server_ms"] for r in results if r["server_ms"] == r["server_ms"]]
    errors = [r for r in results if not r["ok"]]
    stats = {
        "label": label,
        "n": len(results),
        "errors": len(errors),
        "min": min(times),
        "median": statistics.median(times),
        "mean": statistics.fmean(times),
        "max": max(times),
        "server_median": statistics.median(server) if server else float("nan"),
        "over_budget": sum(1 for t in times if t > BUDGET_MS),
    }
    print(f"  {label:<34} n={stats['n']:<3} errors={stats['errors']:<2} "
          f"min={stats['min']:7.2f}ms  median={stats['median']:7.2f}ms  "
          f"mean={stats['mean']:7.2f}ms  max={stats['max']:7.2f}ms")
    return stats


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    args = parser.parse_args()

    token = load_token()
    if not token:
        print("no API_BEARER_TOKEN found in env or .env -- cannot run authenticated tests")
        sys.exit(1)

    base = args.base_url.rstrip("/")
    print(f"target: {base}   auth: bearer token present ({len(token)} chars)")
    print(f"budget: {BUDGET_MS:.0f} ms end-to-end (PRD non-functional requirement)")
    print()

    # -- preflight: confirm auth is actually enforced ---------------------
    print("=" * 100)
    print("PREFLIGHT -- auth is live, so these numbers include the auth check")
    print("=" * 100)
    noauth = urllib.request.Request(
        f"{base}/api/v1/reconcile",
        data=json.dumps({"entity_id": "ACC-10203"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(noauth, timeout=10)
        print("  [FAIL] unauthenticated request SUCCEEDED -- auth is not enforced")
    except urllib.error.HTTPError as exc:
        print(f"  [{'PASS' if exc.code == 401 else 'FAIL'}] unauthenticated request "
              f"rejected with {exc.code}")

    warm = post(base, token, "ACC-10203")
    print(f"  [{'PASS' if warm['ok'] else 'FAIL'}] authenticated request returned "
          f"{warm['status']} ({warm['bytes']:,} bytes)")
    print()

    # -- 1. sequential ----------------------------------------------------
    print("=" * 100)
    print("1. SEQUENTIAL -- 10 requests, one at a time (with auth)")
    print("=" * 100)
    seq = [post(base, token, "ACC-10203") for _ in range(10)]
    print("  per-request (ms): " + " ".join(f"{r['client_ms']:.2f}" for r in seq))
    print()
    seq_stats = summarize("sequential x10", seq)
    print()

    # -- 2. concurrent ----------------------------------------------------
    print("=" * 100)
    print("2. CONCURRENT -- 10 simultaneous requests (PRD: no degradation)")
    print("=" * 100)
    entities = ["ACC-10041", "ACC-10087", "ACC-10112", "ACC-10156",
                "ACC-10203", "ACC-10298", "ACC-10334", "ACC-10390",
                "ACC-10041", "ACC-10203"]
    wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=10) as pool:
        conc = list(pool.map(lambda e: post(base, token, e), entities))
    wall_ms = (time.perf_counter() - wall_start) * 1000

    print(f"  {'entity':<12} {'status':>7} {'client_ms':>10} {'server_ms':>10} "
          f"{'bytes':>8}  {'action':<9} trace_id")
    print("  " + "-" * 92)
    for r in conc:
        print(f"  {str(r['entity_id']):<12} {r['status']:>7} {r['client_ms']:>10.2f} "
              f"{r['server_ms']:>10.2f} {r['bytes']:>8,}  {str(r['action']):<9} {r['trace_id']}")
    print()
    conc_stats = summarize("concurrent x10", conc)
    print(f"  wall-clock for all 10 in parallel: {wall_ms:.2f} ms")
    print()

    # -- 3. sustained -----------------------------------------------------
    print("=" * 100)
    print("3. SUSTAINED -- 5 waves of 10 concurrent (50 requests total)")
    print("=" * 100)
    waves = []
    for wave in range(5):
        with ThreadPoolExecutor(max_workers=10) as pool:
            res = list(pool.map(lambda e: post(base, token, e), entities))
        waves.extend(res)
        errs = sum(1 for r in res if not r["ok"])
        times = [r["client_ms"] for r in res]
        print(f"  wave {wave + 1}: errors={errs}  median={statistics.median(times):7.2f}ms  "
              f"max={max(times):7.2f}ms")
    print()
    sust_stats = summarize("sustained 5x10", waves)
    print()

    # -- checks -----------------------------------------------------------
    print("=" * 100)
    print("CHECKS")
    print("=" * 100)
    all_results = seq + conc + waves
    degradation = conc_stats["median"] / seq_stats["median"] if seq_stats["median"] else 0

    checks = [
        ("no errors across all 70 requests",
         all(r["ok"] for r in all_results)),
        ("all requests returned HTTP 200",
         all(r["status"] == 200 for r in all_results)),
        (f"every request under the {BUDGET_MS:.0f}ms budget",
         all(r["client_ms"] < BUDGET_MS for r in all_results)),
        ("slowest single request under 10% of budget",
         max(r["client_ms"] for r in all_results) < BUDGET_MS * 0.1),
        # MARGINAL ON A SINGLE WORKER: measured 2.94x-3.27x across runs, so this
        # check flaps either side of the threshold at 1 worker. At --workers 4 it
        # is 0.67x and passes comfortably. Left strict on purpose -- see the
        # module docstring. Do not raise this threshold to make a run go green:
        # the failure is the test correctly reporting GIL contention on CPU-bound
        # serialization, and the fix is worker count, not a looser assertion.
        ("10 concurrent did not degrade beyond 3x sequential median",
         degradation < 3.0),
        ("concurrent wall-clock under budget (all 10 done inside one request's budget)",
         wall_ms < BUDGET_MS),
        ("sustained load did not drift (wave medians stable)",
         sust_stats["max"] < BUDGET_MS),
        ("concurrent responses are correct, not just fast",
         all(r["risk_score"] is not None and r["action"] in {"ESCALATE", "REVIEW", "MONITOR"}
             for r in conc)),
    ]
    for label, ok in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")

    print()
    print(f"  sequential median : {seq_stats['median']:.2f} ms")
    print(f"  concurrent median : {conc_stats['median']:.2f} ms  "
          f"({degradation:.2f}x sequential)")
    print(f"  slowest overall   : {max(r['client_ms'] for r in all_results):.2f} ms "
          f"({max(r['client_ms'] for r in all_results) / BUDGET_MS:.1%} of budget)")

    if degradation >= 3.0:
        print()
        print("  NOTE: the 3x degradation check above is MARGINAL on a single uvicorn")
        print("        worker (measured 2.94x-3.27x across runs, so it flaps either side")
        print("        of the threshold). Each response serializes ~8.7KB of JSON, which is")
        print("        CPU-bound, and one worker does that one request at a time under the")
        print("        GIL. Not the audit lock -- AUDIT_ENABLED=false shows the same ratio.")
        print("        Re-run against 4 workers and it passes (~0.67x):")
        print("            uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4")
        print("        Absolute latency is fine either way: worst case here is "
              f"{max(r['client_ms'] for r in all_results):.0f}ms vs a {BUDGET_MS:.0f}ms budget.")

    # -- correctness under concurrency ------------------------------------
    print()
    print("=" * 100)
    print("CORRECTNESS UNDER CONCURRENCY -- same entity must give the same answer")
    print("=" * 100)
    by_entity: dict[str, set] = {}
    for r in conc + waves:
        if r["ok"]:
            by_entity.setdefault(r["entity_id"], set()).add(
                (r["risk_score"], r["action"], r["trace_id"]))
    consistent = True
    for eid, outcomes in sorted(by_entity.items()):
        ok = len(outcomes) == 1
        consistent = consistent and ok
        risk, action, tid = next(iter(outcomes))
        print(f"  {eid:<12} distinct_outcomes={len(outcomes)}  risk={risk:<7} "
              f"{action:<9} {tid}  [{'PASS' if ok else 'FAIL'}]")
    print()
    print(f"  [{'PASS' if consistent else 'FAIL'}] no interleaving corrupted a result")

    # -- audit log integrity ----------------------------------------------
    print()
    print("=" * 100)
    print("AUDIT LOG INTEGRITY AFTER CONCURRENT WRITES")
    print("=" * 100)
    audit = Path(__file__).resolve().parents[1] / "logs" / "audit.jsonl"
    if not audit.exists():
        print("  audit log not found (AUDIT_LOG_PATH may differ) -- skipped")
        return
    lines = [ln for ln in audit.read_text(encoding="utf-8").splitlines() if ln.strip()]
    bad = []
    for n, ln in enumerate(lines, 1):
        try:
            json.loads(ln)
        except json.JSONDecodeError as exc:
            bad.append((n, str(exc)))
    print(f"  lines written      : {len(lines)}")
    print(f"  malformed lines    : {len(bad)}  {bad[:3] if bad else ''}")
    print(f"  [{'PASS' if not bad else 'FAIL'}] concurrent appends did not interleave "
          f"into corrupt JSON")


if __name__ == "__main__":
    main()
