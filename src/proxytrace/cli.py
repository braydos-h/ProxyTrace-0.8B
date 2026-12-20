"""Offline command line interface.

Subcommands are deliberately passive and file-based:

  extract   pcap -> per-flow JSONL records (metadata features)
  prompt    flows JSONL -> rendered flow-card prompts
  stats     flows JSONL -> summary of the records

No payload is decrypted and no traffic is transmitted.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from proxytrace import __version__
from proxytrace.features.extract import extract_pcap, flow_features
from proxytrace.features.prompt import PROMPT_VARIANTS, flow_to_text
from proxytrace.flows.pcap import candidate_flows, reconstruct_flows


def _iter_jsonl(path: Path):
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def cmd_extract(args: argparse.Namespace) -> int:
    records = extract_pcap(
        args.pcap,
        label=args.label,
        experiment_id=args.experiment_id,
        vantage=args.vantage,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    print(f"{len(records)} flows -> {out}", file=sys.stderr)
    return 0


def cmd_prompt(args: argparse.Namespace) -> int:
    n = 0
    for rec in _iter_jsonl(Path(args.flows)):
        if args.limit is not None and n >= args.limit:
            break
        print(f"# flow {rec.get('flow_id', n)} label={rec.get('label', 'na')}")
        print(flow_to_text(rec, max_seq=args.max_seq, variant=args.variant))
        print()
        n += 1
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    counts: dict[str, int] = {}
    total = 0
    packets = 0
    for rec in _iter_jsonl(Path(args.flows)):
        total += 1
        packets += int(rec.get("packets") or 0)
        counts[str(rec.get("label", "na"))] = counts.get(str(rec.get("label", "na")), 0) + 1
    print(json.dumps({"flows": total, "packets": packets, "by_label": counts}, indent=2, sort_keys=True))
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    """Score a feature table with a saved sklearn pipeline (offline, no traffic)."""
    import joblib
    import pandas as pd

    model_path = Path(args.model)
    model = joblib.load(model_path)
    meta_path = model_path.parent / "model_meta.json"
    if not meta_path.exists():
        raise SystemExit(f"missing {meta_path}: expected feature list next to the model")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    features = meta["features"]

    table = Path(args.table)
    df = pd.read_parquet(table) if table.suffix in (".parquet", ".pq") else pd.read_csv(table)
    missing = [c for c in features if c not in df.columns]
    if missing:
        raise SystemExit(f"table is missing {len(missing)} feature columns, e.g. {missing[:5]}")

    p = model.predict_proba(df[features])[:, 1]
    out = df[[c for c in ("experiment_id", "flow_id", "session_id", "label", "class", "is_proxy")
              if c in df.columns]].copy()
    out["p_proxy"] = p
    if args.threshold is not None:
        out["predicted_proxy"] = (p >= args.threshold).astype(int)
    dest = Path(args.out) if args.out else table.with_suffix(".scores.csv")
    out.to_csv(dest, index=False)
    print(f"scored {len(out)} flows -> {dest}", file=sys.stderr)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate a JSON/JSONL artefact against a committed schema."""
    from proxytrace.schemas import KINDS, SchemaValidationError, validate, validate_jsonl

    if args.kind not in KINDS:
        raise SystemExit(f"unknown kind {args.kind!r}; expected one of {sorted(KINDS)}")
    path = Path(args.path)
    if args.jsonl or path.suffix == ".jsonl":
        report = validate_jsonl(args.kind, path)
        print(json.dumps(report, indent=2))
        return 0 if report["invalid"] == 0 else 1
    obj = json.loads(path.read_text(encoding="utf-8"))
    try:
        validate(args.kind, obj)
    except SchemaValidationError as exc:
        print(json.dumps({"kind": exc.kind, "errors": exc.errors}, indent=2), file=sys.stderr)
        return 1
    print(f"{args.kind}: valid ({path})")
    return 0


def cmd_version(_: argparse.Namespace) -> int:
    print(f"proxytrace {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proxytrace", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("extract", help="extract per-flow features from a pcap")
    p.add_argument("--pcap", required=True, help="input .pcap/.pcapng")
    p.add_argument("--out", required=True, help="output flows JSONL")
    p.add_argument("--experiment-id", default="cli", help="experiment identifier stored per flow")
    p.add_argument("--label", default="unknown", help="ground-truth label stored per flow")
    p.add_argument("--vantage", default="client", choices=["client", "server"], help="capture vantage point")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("prompt", help="render flow-card prompts from a flows JSONL")
    p.add_argument("--flows", required=True, help="input flows JSONL (from `extract`)")
    p.add_argument("--variant", default="full", choices=PROMPT_VARIANTS)
    p.add_argument("--max-seq", type=int, default=24)
    p.add_argument("--limit", type=int, default=None)
    p.set_defaults(func=cmd_prompt)

    p = sub.add_parser("stats", help="summarise a flows JSONL")
    p.add_argument("--flows", required=True)
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("score", help="score a feature table with a saved sklearn pipeline")
    p.add_argument("--model", required=True, help="model.joblib written by training/baseline_fold.py")
    p.add_argument("--table", required=True, help="flows parquet/csv with the training feature columns")
    p.add_argument("--out", default=None, help="output CSV (default: <table>.scores.csv)")
    p.add_argument("--threshold", type=float, default=None, help="add a binary prediction column")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("validate", help="validate a JSON/JSONL artefact against a schema")
    p.add_argument("--kind", required=True, help="experiment | session-manifest | feature-manifest | flow-record")
    p.add_argument("--path", required=True, help="JSON file, or JSONL for flow records")
    p.add_argument("--jsonl", action="store_true", help="force JSONL validation")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("version", help="print the package version")
    p.set_defaults(func=cmd_version)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


# Re-exported so downstream tools can use the same flow reconstruction without
# depending on the internal module layout.
__all__ = ["main", "build_parser", "candidate_flows", "reconstruct_flows", "flow_features"]
