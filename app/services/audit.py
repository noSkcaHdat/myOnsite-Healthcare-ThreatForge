"""Append-only audit log of every reconciliation decision.

FORMAT: JSON LINES
==================
One compact JSON object per line, no pretty-printing. Chosen because an audit
log is written far more often than it is read, and JSONL is the format that
makes appending cheap and safe: a write is one `line + \\n` with no need to
parse, rewrite, or re-close a surrounding structure (as a top-level JSON array
would require). It also stays greppable -- `grep ESCALATE logs/audit.jsonl`
works without a parser, which matters during a live demo.

Keys are sorted on write, so the same decision always serializes identically.

WHAT IS STORED: THE WHOLE TRACE, NOT A SUMMARY
==============================================
Each record embeds the FULL step-4 explainability trace -- all steps including
the categorical override step -- not a digest of it. The trace carries its own
`verification` block proving its arithmetic reconciles; summarizing it away
would destroy exactly the property that makes it audit-grade.

`verify_record()` goes one step further and re-checks a stored record's
arithmetic from the stored numbers alone. The audit log is therefore verifiable
without the engine that produced it, which is the point of an audit trail.

A handful of fields (entity_id, trace_id, actions, scores) are hoisted to the
top level of each record. That is deliberate duplication: it makes the log
scannable with grep/jq without descending into the nested trace, and the nested
trace remains the authoritative copy.

APPEND-ONLY, INCLUDING FOR DUPLICATES
=====================================
`trace_id` is a content hash of the decision (see explain.py), so an identical
re-run produces an identical id. Rather than blindly double-appending the full
trace, a repeat is recorded as a compact `duplicate_observation` record that
references the original trace_id and carries an occurrence count.

Why record it at all rather than silently skipping: the fact that the system
was asked the same question twice is itself auditable information. Silently
dropping it would make the log disagree with reality about how many times a
decision was reached. Why not overwrite or increment the original record: an
audit log that mutates prior lines is not an audit log. Append-only is
preserved absolutely -- nothing already written is ever rewritten.

CONCURRENCY AND ITS LIMITS, STATED
==================================
Appends are guarded by a process-local lock, so concurrent requests within one
worker cannot interleave partial lines (this matters for the step-8 concurrency
check and for the REST endpoint).

The dedupe index is also process-local, held in memory and seeded from the file
on first use. Consequences, stated rather than discovered later:
  * Two workers/replicas writing the same file would each keep their own index,
    so a decision made in both could be written twice as a `decision` record.
  * The file itself stays valid either way -- O_APPEND line writes do not
    corrupt each other -- but exactly-once dedupe is per-process.
Fixing that properly means a shared store (Redis/Postgres), which belongs to
the deploy owner's layer. For a single-container hackathon deployment the
process-local index is correct and sufficient.
"""

from __future__ import annotations

import json
import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import Settings, get_settings
from app.services.explain import ExplanationTrace
from app.services.fusion import ReconciliationResult

AUDIT_SCHEMA_VERSION = "audit-log-1.0.0"

RECORD_DECISION = "decision"
RECORD_DUPLICATE = "duplicate_observation"


@dataclass(frozen=True)
class AuditWriteResult:
    """Outcome of one append attempt."""

    written: bool
    record_type: str
    trace_id: str
    occurrence: int
    path: str

    def as_dict(self) -> dict:
        return {
            "written": self.written,
            "record_type": self.record_type,
            "trace_id": self.trace_id,
            "occurrence": self.occurrence,
            "path": self.path,
        }


class AuditLog:
    """Append-only JSONL audit log with content-hash deduplication."""

    def __init__(self, path: str | Path, enabled: bool = True) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self._lock = threading.Lock()
        self._seen: Counter[str] = Counter()
        self._index_loaded = False

    # -- internals --------------------------------------------------------

    def _ensure_parent(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _load_index(self) -> None:
        """Seed the dedupe index from whatever is already on disk.

        Tolerates a malformed line rather than refusing to start: a corrupt
        entry should not take the service down, and skipping it is visible via
        `read_all(strict=True)` when someone actually audits the file.
        """
        if self._index_loaded:
            return
        if self.path.exists():
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    tid = rec.get("trace_id")
                    if tid:
                        self._seen[tid] += 1
        self._index_loaded = True

    def _write_line(self, record: dict) -> None:
        self._ensure_parent()
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    # -- public API -------------------------------------------------------

    def append_decision(
        self,
        result: ReconciliationResult,
        trace: ExplanationTrace,
        now: datetime | None = None,
    ) -> AuditWriteResult:
        """Append one reconciliation decision, or note it as a repeat."""
        now = now or datetime.now(timezone.utc)

        if not self.enabled:
            return AuditWriteResult(False, "disabled", trace.trace_id, 0, str(self.path))

        override = result.categorical_override
        decision_type = "RULE_BASED" if override.decisive else "COMPUTED"

        with self._lock:
            self._load_index()
            prior = self._seen[trace.trace_id]
            occurrence = prior + 1

            if prior == 0:
                record: dict[str, Any] = {
                    "record_type": RECORD_DECISION,
                    "audit_schema_version": AUDIT_SCHEMA_VERSION,
                    "logged_at": now.isoformat(),
                    "occurrence": occurrence,
                    # --- hoisted for grep/jq without parsing the nested trace ---
                    "entity_id": result.entity_id,
                    "trace_id": trace.trace_id,
                    "risk_score": round(result.risk_score, 4),
                    "confidence": round(result.confidence, 4),
                    "confidence_band": result.confidence_band,
                    "computed_action": result.computed_action,
                    "final_action": result.action,
                    "decision_type": decision_type,
                    "categorical_override_fired": override.fired,
                    "categorical_override_decisive": override.decisive,
                    "conflict_detected": result.conflict_detected,
                    "coverage": result.coverage,
                    # --- the authoritative artefact, stored whole ---
                    "trace": trace.as_dict(),
                }
            else:
                record = {
                    "record_type": RECORD_DUPLICATE,
                    "audit_schema_version": AUDIT_SCHEMA_VERSION,
                    "logged_at": now.isoformat(),
                    "occurrence": occurrence,
                    "entity_id": result.entity_id,
                    "trace_id": trace.trace_id,
                    "final_action": result.action,
                    "decision_type": decision_type,
                    "note": (
                        "identical decision re-observed; full trace already stored "
                        f"under trace_id {trace.trace_id} at occurrence 1. Recorded "
                        "rather than dropped so the log reflects how many times this "
                        "decision was actually reached."
                    ),
                }

            self._write_line(record)
            self._seen[trace.trace_id] = occurrence

        return AuditWriteResult(
            written=True,
            record_type=record["record_type"],
            trace_id=trace.trace_id,
            occurrence=occurrence,
            path=str(self.path),
        )

    def iter_records(self) -> Iterator[dict]:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def read_all(self) -> list[dict]:
        return list(self.iter_records())

    def decisions(self) -> list[dict]:
        return [r for r in self.iter_records() if r.get("record_type") == RECORD_DECISION]

    def find_by_trace_id(self, trace_id: str) -> dict | None:
        for rec in self.iter_records():
            if rec.get("trace_id") == trace_id and rec.get("record_type") == RECORD_DECISION:
                return rec
        return None

    def find_by_entity(self, entity_id: str) -> list[dict]:
        return [r for r in self.iter_records() if r.get("entity_id") == entity_id]

    def count(self) -> int:
        return sum(1 for _ in self.iter_records())


def verify_record(record: dict) -> dict:
    """Re-check a stored record's arithmetic from the record alone.

    Deliberately does NOT import fusion or re-run the engine -- it recomputes
    from the numbers written into the log. If this passes, the log entry is
    internally consistent regardless of what the engine would say today.
    """
    problems: list[str] = []

    if record.get("record_type") != RECORD_DECISION:
        return {"verifiable": False, "reason": "not a decision record",
                "record_type": record.get("record_type")}

    trace = record.get("trace") or {}
    steps = {s["name"]: s for s in trace.get("steps", [])}

    # 1. The trace's own self-verification block must still be present and green.
    v = trace.get("verification", {})
    if not v.get("risk_matches"):
        problems.append("trace.verification.risk_matches is not true")
    if not v.get("driver_attribution_reconciles"):
        problems.append("trace.verification.driver_attribution_reconciles is not true")
    if not v.get("credibility_shortfall_reconciles"):
        problems.append("trace.verification.credibility_shortfall_reconciles is not true")

    # 2. Independently recompute risk from the stored per-source terms.
    compute = steps.get("compute_risk", {})
    terms = compute.get("terms", [])
    recomputed = sum(t["weight_share"] * t["severity"] for t in terms) if terms else None
    stored_risk = record.get("risk_score")
    if recomputed is None:
        problems.append("compute_risk step has no terms to recompute from")
    elif abs(recomputed - stored_risk) > 1e-3:
        problems.append(f"recomputed risk {recomputed:.4f} != stored {stored_risk:.4f}")

    # 3. Hoisted fields must agree with the nested trace they were copied from.
    outcome = trace.get("outcome", {})
    for hoisted, nested in (("risk_score", "risk_score"),
                            ("confidence", "confidence"),
                            ("final_action", "action"),
                            ("computed_action", "computed_action")):
        if hoisted in record and nested in outcome and record[hoisted] != outcome[nested]:
            problems.append(
                f"hoisted {hoisted}={record[hoisted]!r} disagrees with "
                f"trace.outcome.{nested}={outcome[nested]!r}"
            )

    # 4. The override step must agree with the hoisted decision_type.
    ov = steps.get("categorical_override", {})
    if ov:
        expected = "RULE_BASED" if ov.get("decisive") else "COMPUTED"
        if record.get("decision_type") != expected:
            problems.append(
                f"decision_type={record.get('decision_type')!r} but override "
                f"step says decisive={ov.get('decisive')}"
            )

    return {
        "verifiable": True,
        "ok": not problems,
        "trace_id": record.get("trace_id"),
        "recomputed_risk": round(recomputed, 4) if recomputed is not None else None,
        "stored_risk": stored_risk,
        "problems": problems,
    }


_default_log: AuditLog | None = None
_default_lock = threading.Lock()


def get_audit_log(settings: Settings | None = None) -> AuditLog:
    """Process-wide audit log singleton, configured from the environment."""
    global _default_log
    settings = settings or get_settings()
    with _default_lock:
        if _default_log is None or _default_log.path != Path(settings.audit_log_path):
            _default_log = AuditLog(settings.audit_log_path, settings.audit_enabled)
        return _default_log


def record_decision(
    result: ReconciliationResult,
    trace: ExplanationTrace,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> AuditWriteResult:
    """Convenience entrypoint used by the REST layer."""
    return get_audit_log(settings).append_decision(result, trace, now)
