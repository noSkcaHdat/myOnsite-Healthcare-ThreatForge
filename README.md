# ThreatForge — Reconciliation Engine

**Working reference, not the final deliverable doc.** This covers the scoring/reconciliation
modules so you can build the REST and deploy layer on top without reading the code.

Status: steps 1–5 done (mock data → credibility → fusion → explainability → audit log).
Step 6 (REST endpoint) is next. This file gets updated as steps land.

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

Every script ends in `[PASS]` / `[FAIL]` lines. All should be PASS.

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

## 5. What to expect from the REST endpoint (step 6)

> **PROVISIONAL — this is my proposal, not agreed yet.** Confirm with me before you
> build against it; a couple of these are exactly what we need to sync on.

**Likely:** `POST /api/v1/reconcile`, bearer token in an `Authorization` header.

**You send:** one internal transaction signal and/or one external threat signal for the
same account. Either may be omitted — a missing counterpart is handled, not an error.

**You get back:** roughly this shape —

```json
{
  "entity_id": "ACC-10203",
  "risk_score": 0.5571,
  "confidence": 0.5882,
  "confidence_band": "moderate",
  "action": "REVIEW",
  "computed_action": "REVIEW",
  "decision_type": "COMPUTED",
  "timestamp": "2026-08-22T04:43:12Z",
  "trace_id": "305d861e60ae753f",
  "explanation": { "...full step-by-step receipt..." }
}
```

- `action` — `ESCALATE` / `REVIEW` / `MONITOR`. This is the one your dashboard cares about.
- `decision_type` — `COMPUTED` (the maths decided) or `RULE_BASED` (sanctions rule forced it).
- `trace_id` — stable ID for this exact decision; matches the audit log line.
- `explanation` — large (~8 KB). We may return it only on request; **flag it if payload
  size matters for your setup.**

**Config you'll want** (all environment variables, nothing hardcoded):
`HOST` (default `0.0.0.0`), `PORT` (default `8000`), `AUDIT_LOG_PATH`
(default `logs/audit.jsonl` — needs a writable path or mounted volume), `LOG_LEVEL`.
Full list in `.env.example`.

**Two things to settle between us:**
1. Does `GET` mean *re-run the calculation*, or *look up a past decision*? The second
   makes every query a full file scan and would push us toward a real database.
2. Do you want the full explanation inline, or a summary plus a link to fetch it?

---

## 6. Not your problem

You do **not** need to read, understand, or modify:

- `app/services/credibility.py`
- `app/services/fusion.py`
- `app/services/explain.py`
- `app/mocks/generators.py`

Just call the endpoint and use the response. If a number looks wrong, send me the
`trace_id` — I can reconstruct the entire decision from it.

**Yours:** container, host/port config, IAM and the sanctions-feed allowlist (4c),
TLS/encryption in transit, and getting `AUDIT_LOG_PATH` pointed somewhere that persists.

**Known limits to design around:** the audit log's duplicate-detection is per-process,
so two replicas writing the same file could each log the same decision once. The file
stays valid; exactly-once would need shared storage (Redis/Postgres). Fine for the demo
— worth knowing if you scale past one container.
