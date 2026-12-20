"""Validation of dataset artefacts against the committed JSON schemas.

Schemas live in ``datasets/schemas/`` at the repository root. Set
``PROXYTRACE_SCHEMA_DIR`` to point somewhere else (for example when the
package is installed outside the source tree).
"""
from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

KINDS = {
    "experiment": "experiment.schema.json",
    "session-manifest": "session-manifest.schema.json",
    "feature-manifest": "feature-manifest.schema.json",
    "flow-record": "flow-record.schema.json",
}


class SchemaValidationError(ValueError):
    """Raised when an artefact does not match its schema."""

    def __init__(self, kind: str, errors: list[str]):
        self.kind = kind
        self.errors = errors
        super().__init__(f"{kind}: {len(errors)} schema error(s): " + "; ".join(errors[:5]))


def schema_dir() -> Path:
    env = os.environ.get("PROXYTRACE_SCHEMA_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "datasets" / "schemas"


def load_schema(kind: str) -> dict:
    if kind not in KINDS:
        raise KeyError(f"unknown kind {kind!r}; expected one of {sorted(KINDS)}")
    path = schema_dir() / KINDS[kind]
    return json.loads(path.read_text(encoding="utf-8"))


def iter_errors(kind: str, obj: Any) -> Iterator[str]:
    validator = Draft202012Validator(load_schema(kind), format_checker=FormatChecker())
    for err in sorted(validator.iter_errors(obj), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "<root>"
        yield f"{where}: {err.message}"


def validate(kind: str, obj: Any) -> None:
    errors = list(iter_errors(kind, obj))
    if errors:
        raise SchemaValidationError(kind, errors)


def validate_jsonl(kind: str, path: str | Path, max_errors: int = 20) -> dict:
    """Validate every line of a JSONL file; returns a small report."""
    n = 0
    bad = 0
    errors: list[str] = []
    with Path(path).open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            n += 1
            obj = json.loads(line)
            errs = list(iter_errors(kind, obj))
            if errs:
                bad += 1
                if len(errors) < max_errors:
                    errors.extend(f"line {lineno}: {e}" for e in errs[:3])
    return {"kind": kind, "path": str(path), "records": n, "invalid": bad, "errors": errors}
