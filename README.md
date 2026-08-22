# ThreatForge — Reconciliation Engine

**Working reference, not the final deliverable doc.** This covers the scoring/reconciliation
modules so you can build the REST and deploy layer on top without reading the code.

Status: steps 1–7 done (mock data → credibility → fusion → explainability → audit log
→ REST endpoint with bearer-token auth → latency/concurrency check). My slice is
feature-complete. This file gets updated as things change.

---

## 1. What this does

It takes two sources that disagree about the same bank account — our own transaction
system saying "this looks like fraud", and an outside threat feed saying something
different — works out **which source deserves more trust and by how much**, and produces
a single risk score plus a full written record of how it got there. The point is to stop
sending analysts false alarms just because some external feed shouted loudly.

---

## 2. What each file does

| File | What it does |
|---|---|
| `app/mocks/generators.py` | Makes up fake test data — 7 fake transactions and 7 fake threat-feed reports, covering cases where the two sources agree, disagree, or where one is missing entirely. |
| `app/services/credibility.py` | Scores **how much we trust a source**, 0 to 1, based on its past accuracy, how often it's been wrong, whether anyone else confirms it, and how old the information is. |
| `app/services/fusion.py` | Combines the two sources into **one risk score plus a confidence level**, giving more weight to the more trustworthy source. Also decides ESCALATE / REVIEW / MONITOR. |
| `app/services/explain.py` | Builds the **receipt** — a step-by-step record of exactly how the score was calculated and what pushed it up or down. |
| `app/services/audit.py` | Writes every decision to `logs/audit.jsonl` — one line per decision, including the full receipt. Append-only; nothing ever gets rewritten. |
| `app/config.py` | All settings read from environment variables. Nothing is hardcoded. **This is the file that matters for your deploy config.** |

---

## 3. How to run it and see it work

All commands from the project root. Windows paths shown.

```bash
.venv/Scripts/python.exe scripts/show_mock_data.py
```
Prints the fake data. You'll see two tables and a list of which accounts are
"agreement" cases vs "conflict" cases.

```bash
.venv/Scripts/python.exe scripts/test_credibility.py
```
Scores all 14 fake signals for trustworthiness. **What to look for:** account
`ACC-10203` — an external feed claims 0.93 danger but only earns 0.30 trust, because
that feed is wrong 47% of the time and its data is two weeks stale. Ends with a list
of PASS checks.

```bash
.venv/Scripts/python.exe scripts/test_fusion.py
```
Combines both sources for all 8 accounts. **What to look for:** the agreement case
scores 0.91 and escalates; the untrustworthy-loud-feed case scores 0.56 and does not.
A table at the end shows every account's outcome.

```bash
.venv/Scripts/python.exe scripts/test_explain.py
```
Prints the full receipt for one conflict case — every step, every number.
Ends with PASS checks confirming the receipt's arithmetic adds up.

```bash
.venv/Scripts/python.exe scripts/test_categorical_override.py
```
Shows the sanctions rule (see below). Three cases: rule fires and matters, rule fires
but changes nothing, rule doesn't apply.

```bash
.venv/Scripts/python.exe scripts/test_audit.py
```
Runs 4 decisions, writes them to a log file, then re-runs the same 4 to prove
duplicates aren't double-written. Prints the raw log lines.

```bash
# needs the server running first:
#   .venv/Scripts/python.exe run.py
.venv/Scripts/python.exe scripts/test_latency.py
```
Fires 70 authenticated requests — sequential, 10-at-once, then sustained — and reports
timings against the 2-second budget. **Expect one check to flap on a single worker**
(the 3× degradation one); that's explained in section 5 and in the script's own header.

Every script ends in `[PASS]` / `[FAIL]` lines. All should be PASS, with that one
documented exception.

---

## 4. Four decisions that affect what you build

### a) "How alarming" and "how trustworthy" are scored separately

A source shouting loudly does **not** make it more believable. We score the danger level
and the source's reliability as two independent things, then combine them. A panicky
report from a feed with a bad track record gets quietly discounted instead of triggering
an alert.

*Why you care:* the risk score in the response is already trust-adjusted. Don't apply
your own weighting on top of it.

### b) Internal data starts with a small trust advantage

Our own transaction records get a slight head start over external feeds, because we
*watched the transaction happen* — an outside feed is relaying a claim we can't verify.
It's a small advantage, it's documented, and every response shows it separately so
anyone reviewing can see whether it actually affected the outcome. (On our test data,
it never changed a single decision.)

*Why you care:* mostly you don't — just know the response has an "evidence vs
structural" split and that's what it means.

### c) Sanctions hits force an escalation regardless of the score — **this one needs you**

As I messaged you:

> Our fusion logic gives any feed the power to force an ESCALATE just by claiming
> `sanctions_watchlist`, with no credibility check. That's intentional (missing a real
> sanctions hit is a much bigger risk than a false alarm on one), but it means whatever
> auth/IAM layer you build needs to control which feeds are allowed to assert that
> field — otherwise a bad or misconfigured feed could force-escalate anything.

Nothing in my scoring layer can prevent this, by design — the whole point is to not
second-guess a sanctions hit. It's an authorisation question (who is allowed to say
this?) rather than a scoring one (do we believe them?), which is why the control has to
live in your layer.

### d) No live AI/LLM calls anywhere in this path

The explanation is built with plain arithmetic. **Nothing calls out to an AI service,
and nothing touches the network.** Deliberate: the PRD requires under 2 seconds
end-to-end, and an external AI call is the most likely thing to blow that budget.

*Why you care:* your deploy needs **no AI API keys, no outbound network access, and no
rate-limit handling** for this service. Building the explanation takes about
**0.25 milliseconds**. If we add human-readable AI summaries later, they'll run
*after* the response goes out, never blocking it.

---

## 5. The REST endpoint — final contract

**Built and tested.** Safe to build against.

### Auth — required on every `/api/v1` route

```
Authorization: Bearer <API_BEARER_TOKEN>
```

Without it you get `401` + `WWW-Authenticate: Bearer`. `/health` and `/ready` are
deliberately **open** so load balancers and container probes work without credentials.

⚠️ **The service refuses to start** if `AUTH_ENABLED=true` and `API_BEARER_TOKEN` is
empty. That's on purpose — a misconfigured deploy should break loudly, not quietly serve
open endpoints. Generate a token per environment:
`python -c "import secrets; print(secrets.token_urlsafe(32))"`

This is a **shared secret, not IAM**. It has no idea *who* is calling, so it cannot do
the per-feed sanctions allowlist from section 4c — that still needs your layer.

### Routes

| Route | What it does |
|---|---|
| `POST /api/v1/reconcile` | Body: `{"entity_id": "ACC-10203"}`, **or** raw `{"internal": {...}, "external": {...}}`. Either signal may be omitted. |
| `GET /api/v1/reconcile/{entity_id}` | Same result, re-run fresh. **Not** a lookup of a stored decision — it recomputes every call. |
| `GET /api/v1/entities` | The 8 valid entity IDs and what each demonstrates. |
| `GET /health`, `GET /ready` | Probes. No auth. |

### Example

```bash
curl -X POST http://localhost:8000/api/v1/reconcile \
  -H "Authorization: Bearer $API_BEARER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"entity_id":"ACC-10203"}'
```

### Response — real output, not a sketch

```json
{
  "entity_id": "ACC-10203",
  "risk_score": 0.5571,
  "confidence": 0.5882,
  "confidence_band": "moderate",
  "action": "REVIEW",
  "computed_action": "REVIEW",
  "decision_type": "COMPUTED",
  "timestamp": "2026-08-22T05:07:18.829328+00:00",
  "trace_id": "305d861e60ae753f",
  "coverage": "both_streams",
  "sources_used": ["internal_transaction_log", "external_threat_feed"],
  "conflict": {
    "detected": true,
    "divergence": 0.5124,
    "dominant_source": "internal_transaction_log",
    "resolution": "internal_transaction_log carried the higher credibility (0.814 vs 0.296)..."
  },
  "audit": {
    "trace_id": "305d861e60ae753f",
    "record_type": "decision",
    "occurrence": 1,
    "written": true
  },
  "explanation": { "...full step-by-step receipt, ~8.6 KB..." }
}
```

**The fields you'll actually use:**

- `action` — `ESCALATE` / `REVIEW` / `MONITOR`. The one your dashboard cares about.
- `decision_type` — `COMPUTED` (the maths decided) or `RULE_BASED` (sanctions rule forced it).
- `trace_id` — stable ID for this exact decision; matches the audit log line exactly.
- `confidence_band` — `high` / `moderate` / `low`.
- `explanation` — the full receipt, ~8.6 KB. See below if that's too heavy.

**Errors:** `401` no/bad token · `404` unknown entity (response lists the valid IDs) ·
`422` empty body, or two signals naming different accounts.

**Every response carries** `X-Request-ID` and `X-Process-Time-Ms` headers — server-side
timing on every call, so you never have to guess at latency.

### Measured performance

Tested with auth on, 70 requests, **zero errors**, all HTTP 200.

| | median | slowest |
|---|---|---|
| One at a time (×10) | ~18 ms | 35 ms |
| 10 at once | ~53 ms | 63 ms |
| Sustained (50 requests) | ~38 ms | 57 ms |

Budget is 2000 ms, so the worst case is about **3%** of it. Plenty of room.

### ⚙️ Run with `--workers 4` in production

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
```

**Why:** each response builds ~8.7 KB of JSON, which is CPU work. A single worker does
that one request at a time, so 10 simultaneous requests each get roughly **3× slower**
(still only ~60 ms — nowhere near the limit, but measurable). Four workers are four
separate processes that don't queue behind each other, and the effect disappears
entirely — concurrent requests came out *faster* than sequential ones (0.67×).

Not urgent for correctness. It's the difference between "comfortably fast" and
"comfortably fast under load."

### ⚠️ Warm the service before any live demo

Send one throwaway request after startup, before anyone is watching:

```bash
curl -s -o /dev/null -H "Authorization: Bearer $API_BEARER_TOKEN" \
  http://localhost:8000/api/v1/reconcile/ACC-10041
```

On the very first 4-worker launch, one request took **30 seconds** — the worker
processes were still starting up. It did **not** happen again on retest (33 ms worst
case), so it looks like a one-off cold start rather than a bug. But it's the kind of
thing that would happen live on stage, and one warm-up request removes the risk.

### Env vars — the flex points

| Variable | Default | Why you'd change it |
|---|---|---|
| `HOST` | `0.0.0.0` | Required for AWS. Leave it. |
| `PORT` | `8000` | Change freely, nothing depends on it. |
| `API_BEARER_TOKEN` | *(none)* | **Required.** Service won't start without it. |
| `AUTH_ENABLED` | `true` | `false` only for local dev. |
| `AUDIT_LOG_PATH` | `logs/audit.jsonl` | **Needs a writable path or mounted volume.** |
| `RESPONSE_INCLUDE_TRACE` | `true` | Set `false` to drop the ~8.6 KB `explanation`. |
| `LOG_LEVEL` | `INFO` | |
| `MOCK_SEED` | `42` | Which fixture dataset entity lookups serve. |

Full list (30 vars) in `.env.example`.

**If the payload is too heavy:** set `RESPONSE_INCLUDE_TRACE=false`. Response drops from
**8,608 → 802 bytes**. The `explanation` key is simply *absent* — nothing is renamed or
restructured, so code written against the full response keeps working. The trace stays
retrievable from the audit log by `trace_id`.

### Both questions from before are now settled

1. **GET re-runs fusion** rather than looking up a stored decision — no O(n) file scan,
   no database needed.
2. **Full trace inline by default**, with the one-env-var switch above if your testing
   says it's too big.

---

## 6. Not your problem

You do **not** need to read, understand, or modify:

- `app/services/credibility.py`
- `app/services/fusion.py`
- `app/services/explain.py`
- `app/mocks/generators.py`

Just call the endpoint and use the response. If a number looks wrong, send me the
`trace_id` — I can reconstruct the entire decision from it.

**Yours:** container, host/port config, **`--workers 4`** and a warm-up request (both in
section 5), real IAM and the sanctions-feed allowlist (4c), TLS/encryption in transit,
and getting `AUDIT_LOG_PATH` pointed somewhere that persists.
There is now a bearer-token stub on my side so the endpoints aren't open, but it's a
shared secret with no notion of caller identity — it does not replace what you're building.

**Known limits to design around:** the audit log's duplicate-detection is per-process,
so two replicas writing the same file could each log the same decision once. The file
stays valid; exactly-once would need shared storage (Redis/Postgres). Fine for the demo
— worth knowing if you scale past one container.
