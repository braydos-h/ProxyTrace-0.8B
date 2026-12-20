"""Offline CLI: extract, prompt, stats, version."""
from __future__ import annotations

import json

from proxytrace.cli import build_parser, main


def test_parser_requires_subcommand():
    try:
        build_parser().parse_args([])
    except SystemExit as exc:
        assert exc.code == 2
    else:  # pragma: no cover
        raise AssertionError("expected SystemExit")


def test_extract_prompt_stats_roundtrip(tls_pcap, tmp_path, capsys):
    flows = tmp_path / "flows.jsonl"
    assert main(["extract", "--pcap", str(tls_pcap), "--out", str(flows),
                 "--experiment-id", "unit", "--label", "benign"]) == 0
    lines = [json.loads(line) for line in flows.read_text().splitlines()]
    assert len(lines) == 1 and lines[0]["experiment_id"] == "unit"

    assert main(["prompt", "--flows", str(flows), "--variant", "no_timing"]) == 0
    out = capsys.readouterr().out
    assert "FLOW" not in out  # flow card only, the prompt wrapper is added by prompt_text
    assert "SEQ" in out

    assert main(["stats", "--flows", str(flows)]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["flows"] == 1 and stats["by_label"] == {"benign": 1}


def test_version(capsys):
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip().startswith("proxytrace ")


def test_score_with_saved_pipeline(tmp_path):
    import joblib
    import pandas as pd
    from sklearn.pipeline import Pipeline
    from sklearn.tree import DecisionTreeClassifier

    rng = pd.DataFrame({
        "a": [0.0, 0.1, 0.2, 0.9, 1.0, 1.1],
        "b": [1, 0, 1, 0, 1, 0],
        "is_proxy": [0, 0, 0, 1, 1, 1],
    })
    pipe = Pipeline([("clf", DecisionTreeClassifier(max_depth=1, random_state=0))])
    pipe.fit(rng[["a", "b"]], rng["is_proxy"])
    model_dir = tmp_path / "run"
    model_dir.mkdir()
    joblib.dump(pipe, model_dir / "model.joblib")
    (model_dir / "model_meta.json").write_text(json.dumps({"model": "tree", "features": ["a", "b"]}))

    table = tmp_path / "flows.csv"
    rng.to_csv(table, index=False)
    out = tmp_path / "scores.csv"
    assert main(["score", "--model", str(model_dir / "model.joblib"),
                 "--table", str(table), "--out", str(out), "--threshold", "0.5"]) == 0
    scored = pd.read_csv(out)
    assert len(scored) == 6
    assert (scored.loc[scored["is_proxy"] == 1, "p_proxy"] > 0.5).all()
    assert "predicted_proxy" in scored.columns


def test_score_rejects_missing_features(tmp_path):
    import joblib
    import pandas as pd
    from sklearn.tree import DecisionTreeClassifier

    model_dir = tmp_path / "run"
    model_dir.mkdir()
    clf = DecisionTreeClassifier(max_depth=1).fit([[0.0], [1.0]], [0, 1])
    joblib.dump(clf, model_dir / "model.joblib")
    (model_dir / "model_meta.json").write_text(json.dumps({"features": ["a"]}))
    table = tmp_path / "flows.csv"
    pd.DataFrame({"b": [1, 2]}).to_csv(table, index=False)
    try:
        main(["score", "--model", str(model_dir / "model.joblib"), "--table", str(table)])
    except SystemExit as exc:
        assert "missing" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected SystemExit for a table without the model features")
