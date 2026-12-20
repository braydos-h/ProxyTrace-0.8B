"""JSON schema validation for datasets, manifests and flow records."""
from __future__ import annotations

import json

import pytest

from proxytrace.features.extract import extract_pcap
from proxytrace.schemas import KINDS, SchemaValidationError, iter_errors, validate, validate_jsonl

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_every_schema_loads(kind):
    assert iter_errors(kind, {})  # empty object is invalid for all of them
    list(iter_errors(kind, {}))


def test_all_experiment_metadata_validates():
    files = sorted((ROOT / "experiments").glob("*/*/metadata.json"))
    assert len(files) > 100
    for path in files:
        validate("experiment", json.loads(path.read_text()))


def test_real_session_manifest_validates():
    path = ROOT / "datasets" / "manifests" / "20261206-chrome-lan.json"
    validate("session-manifest", json.loads(path.read_text()))


def test_real_feature_manifest_validates():
    path = ROOT / "datasets" / "manifests" / "pilot-v1.json"
    validate("feature-manifest", json.loads(path.read_text()))


def test_flow_record_validates_and_jsonl_roundtrip(tls_pcap, tmp_path):
    rec = extract_pcap(tls_pcap, label="benign", experiment_id="unit")[0]
    validate("flow-record", rec)
    path = tmp_path / "flows.jsonl"
    path.write_text(json.dumps(rec) + "\n" + json.dumps(rec) + "\n")
    report = validate_jsonl("flow-record", path)
    assert report["records"] == 2 and report["invalid"] == 0


def test_invalid_records_are_rejected(tls_pcap, tmp_path):
    rec = extract_pcap(tls_pcap, label="benign", experiment_id="unit")[0]
    bad = dict(rec, proto=99, vantage="middle")
    with pytest.raises(SchemaValidationError) as exc:
        validate("flow-record", bad)
    assert exc.value.kind == "flow-record"

    path = tmp_path / "flows.jsonl"
    path.write_text(json.dumps(bad) + "\n")
    report = validate_jsonl("flow-record", path)
    assert report["records"] == 1 and report["invalid"] == 1


def test_unknown_kind():
    with pytest.raises(KeyError):
        validate("nope", {})
