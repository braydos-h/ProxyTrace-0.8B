"""Shadow-first policy engine for per-flow decisions.

Design rules:

* Passive by default. ``mode="shadow"`` records what *would* happen and never
  returns an enforcing decision.
* An allowlist is checked before any threshold, so a known-good destination
  can never be blocked by a score.
* Every decision is an event with a stable schema, written as one JSON object
  per line to an audit file.
* No traffic is read, sent or modified here; the engine only maps a score to a
  decision and an audit record.

Example event::

    {"schema": "proxytrace.event.v1", "ts_utc": "...", "flow_id": 7,
     "score": 0.93, "threshold_flag": 0.8, "threshold_block": 0.99,
     "mode": "shadow", "decision": "would_block", "reason": "score>=block",
     "allowlisted": false}
"""
from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = "proxytrace.event.v1"
DECISIONS = ("allow", "flag", "block", "would_flag", "would_block")
REQUIRED_FIELDS = ("schema", "ts_utc", "flow_id", "score", "mode", "decision", "allowlisted")


@dataclass
class PolicyConfig:
    threshold_flag: float = 0.80
    threshold_block: float = 0.99
    mode: str = "shadow"  # shadow | enforce
    allowlist: dict[str, tuple] = field(default_factory=dict)  # key -> allowed values

    def __post_init__(self) -> None:
        if self.mode not in ("shadow", "enforce"):
            raise ValueError(f"mode must be shadow or enforce, got {self.mode!r}")
        if not 0.0 <= self.threshold_flag <= self.threshold_block <= 1.0:
            raise ValueError("expected 0 <= threshold_flag <= threshold_block <= 1")


def validate_event(event: dict[str, Any]) -> None:
    """Raise ValueError if `event` does not match the documented schema."""
    missing = [k for k in REQUIRED_FIELDS if k not in event]
    if missing:
        raise ValueError(f"event missing fields: {missing}")
    if event["schema"] != SCHEMA:
        raise ValueError(f"unexpected schema {event['schema']!r}")
    if event["decision"] not in DECISIONS:
        raise ValueError(f"unexpected decision {event['decision']!r}")
    if not isinstance(event["allowlisted"], bool):
        raise ValueError("allowlisted must be a bool")
    if not 0.0 <= float(event["score"]) <= 1.0:
        raise ValueError("score must be in [0, 1]")


class PolicyEngine:
    def __init__(self, config: PolicyConfig | None = None, audit_path: str | Path | None = None):
        self.config = config or PolicyConfig()
        self.audit_path = Path(audit_path) if audit_path else None
        self.events: list[dict] = []

    def is_allowlisted(self, meta: dict[str, Any]) -> bool:
        for key, allowed in self.config.allowlist.items():
            if meta.get(key) in allowed:
                return True
        return False

    def decide(self, flow_id: Any, score: float, meta: dict[str, Any] | None = None) -> dict:
        meta = meta or {}
        score = float(score)
        allow = self.is_allowlisted(meta)
        if allow:
            decision, reason = "allow", "allowlist"
        elif score >= self.config.threshold_block:
            decision, reason = "block", "score>=block"
        elif score >= self.config.threshold_flag:
            decision, reason = "flag", "score>=flag"
        else:
            decision, reason = "allow", "score<flag"

        if self.config.mode == "shadow" and decision in ("block", "flag"):
            decision = f"would_{decision}"

        event = {
            "schema": SCHEMA,
            "ts_utc": datetime.now(UTC).isoformat(),
            "flow_id": flow_id,
            "score": round(score, 6),
            "threshold_flag": self.config.threshold_flag,
            "threshold_block": self.config.threshold_block,
            "mode": self.config.mode,
            "decision": decision,
            "reason": reason,
            "allowlisted": allow,
        }
        validate_event(event)
        self.events.append(event)
        if self.audit_path is not None:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
        return event

    def run(self, scored: Iterable[tuple[Any, float, dict]]) -> list[dict]:
        return [self.decide(flow_id, score, meta) for flow_id, score, meta in scored]
