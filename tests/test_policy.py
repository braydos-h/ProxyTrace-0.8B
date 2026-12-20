"""Policy engine: thresholds, allowlist, shadow mode and JSONL audit events."""
from __future__ import annotations

import json

import pytest

from proxytrace.policy.engine import PolicyConfig, PolicyEngine, validate_event


def test_thresholds_and_shadow():
    eng = PolicyEngine(PolicyConfig(threshold_flag=0.8, threshold_block=0.99, mode="shadow"))
    assert eng.decide(1, 0.1)["decision"] == "allow"
    assert eng.decide(2, 0.85)["decision"] == "would_flag"
    assert eng.decide(3, 0.999)["decision"] == "would_block"
    for e in eng.events:
        validate_event(e)


def test_enforce_mode_blocks():
    eng = PolicyEngine(PolicyConfig(mode="enforce"))
    assert eng.decide(1, 0.999)["decision"] == "block"
    assert eng.decide(2, 0.85)["decision"] == "flag"


def test_allowlist_wins_over_score():
    eng = PolicyEngine(PolicyConfig(mode="enforce", allowlist={"server_port": (443,)}))
    event = eng.decide(1, 1.0, {"server_port": 443})
    assert event["decision"] == "allow" and event["allowlisted"] is True
    assert event["reason"] == "allowlist"
    assert eng.decide(2, 1.0, {"server_port": 8443})["decision"] == "block"


def test_audit_jsonl_roundtrip(tmp_path):
    path = tmp_path / "audit" / "events.jsonl"
    eng = PolicyEngine(PolicyConfig(mode="shadow"), audit_path=path)
    eng.run([(1, 0.1, {}), (2, 0.9, {}), (3, 0.999, {})])
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(lines) == 3
    assert [e["decision"] for e in lines] == ["allow", "would_flag", "would_block"]
    assert all(e["schema"] == "proxytrace.event.v1" for e in lines)


def test_invalid_config_and_events():
    with pytest.raises(ValueError):
        PolicyConfig(threshold_flag=0.9, threshold_block=0.5)
    with pytest.raises(ValueError):
        PolicyConfig(mode="block")
    with pytest.raises(ValueError):
        validate_event({"schema": "wrong"})
    eng = PolicyEngine()
    event = eng.decide(1, 0.5)
    bad = dict(event, decision="drop")
    with pytest.raises(ValueError):
        validate_event(bad)
