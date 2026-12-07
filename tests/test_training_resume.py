import json

from nativespecter.training import prepare_analyses


def test_prepare_analyses_reuses_completed_report(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"not analyzed here")
    record = {"path": apk, "label": 0.0, "class_name": "benign"}

    def fail_if_called(*args, **kwargs):
        raise AssertionError("completed APK should not be analyzed again")

    report = (tmp_path / "analyses" / "train" / "benign")
    import hashlib
    digest = hashlib.sha256(str(apk).encode()).hexdigest()[:16]
    report = report / digest / "modular" / "analysis" / "analysis.json"
    report.parent.mkdir(parents=True)
    report.write_text(json.dumps({
        "schema_version": "0.3",
        "feature_schema_version": 2,
        "behavior_subgraph": {},
    }))

    monkeypatch.setattr("nativespecter.training.analyze_apk", fail_if_called)
    analyses = prepare_analyses([record], "train", tmp_path)

    assert analyses[0]["sample_label"] == 0.0
