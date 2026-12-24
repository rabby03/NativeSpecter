import json

from nativespecter.training import (
    _analysis_path,
    _legacy_analysis_path,
    _legacy_split_analysis_path,
    _looks_like_analysis_dataset,
    _record_digest,
    discover_pre_split_extracted_dataset,
    prepare_analyses,
)


def _record(tmp_path, class_name="benign", label=0.0):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"not analyzed here")

    return {
        "path": apk,
        "label": label,
        "class_name": class_name,
    }


def _analysis():
    return {
        "schema_version": "0.3",
        "behavior_subgraph": {},
        "candidate_graph": {},
        "candidate_paths": [],
        "findings": [],
    }


def _write_report(path, analysis=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(analysis if analysis is not None else _analysis()),
        encoding="utf-8",
    )


def _fail_if_called(*args, **kwargs):
    raise AssertionError("cached analysis should not be analyzed again")


def test_analysis_path_is_partitioned_by_split_and_class(tmp_path):
    record = _record(tmp_path)
    digest = _record_digest(record)

    for split in ("train", "validation", "test"):
        assert _analysis_path(tmp_path, split, record) == (
            tmp_path
            / "analyses"
            / split
            / "benign"
            / digest
            / "modular"
            / "analysis"
            / "analysis.json"
        )


def test_preferred_analysis_layout_is_reused(tmp_path, monkeypatch):
    record = _record(tmp_path, class_name="malicious", label=1.0)
    report = _analysis_path(tmp_path, "train", record)
    _write_report(report)

    monkeypatch.setattr("nativespecter.training.analyze_apk", _fail_if_called)

    analyses = prepare_analyses([record], "train", tmp_path)

    assert len(analyses) == 1
    assert analyses[0]["sample_label"] == 1.0
    assert report.is_file()


def test_split_only_cache_is_reused_and_promoted(tmp_path, monkeypatch):
    record = _record(tmp_path)
    split_only = (
        tmp_path
        / "analyses"
        / "train"
        / _record_digest(record)
        / "modular"
        / "analysis"
        / "training.json"
    )
    _write_report(split_only)

    monkeypatch.setattr("nativespecter.training.analyze_apk", _fail_if_called)

    analyses = prepare_analyses([record], "train", tmp_path)

    assert len(analyses) == 1
    assert _analysis_path(tmp_path, "train", record).is_file()
    assert not split_only.exists()


def test_flat_legacy_cache_is_reused_and_promoted(tmp_path, monkeypatch):
    record = _record(tmp_path)
    legacy = _legacy_analysis_path(tmp_path, record)
    _write_report(legacy)

    monkeypatch.setattr("nativespecter.training.analyze_apk", _fail_if_called)

    analyses = prepare_analyses([record], "validation", tmp_path)

    assert len(analyses) == 1
    assert analyses[0]["sample_label"] == 0.0
    assert _analysis_path(tmp_path, "validation", record).is_file()
    assert not legacy.exists()


def test_legacy_split_cache_is_reused_and_promoted(tmp_path, monkeypatch):
    record = _record(tmp_path, class_name="malicious", label=1.0)
    legacy = _legacy_split_analysis_path(tmp_path, "test", record)
    _write_report(legacy)

    monkeypatch.setattr("nativespecter.training.analyze_apk", _fail_if_called)

    analyses = prepare_analyses([record], "test", tmp_path)

    assert len(analyses) == 1
    assert analyses[0]["sample_label"] == 1.0
    assert _analysis_path(tmp_path, "test", record).is_file()
    assert not legacy.exists()


def test_analysis_tree_without_apks_is_detected_and_discovered(tmp_path):
    root = tmp_path / "analyses"
    for split in ("train", "validation", "test"):
        _write_report(
            root
            / split
            / "benign"
            / "benign-digest"
            / "modular"
            / "analysis"
            / "analysis.json"
        )
        _write_report(
            root
            / split
            / "malicious"
            / "malicious-digest"
            / "modular"
            / "analysis"
            / "analysis.json"
        )

    assert _looks_like_analysis_dataset(root)

    splits = discover_pre_split_extracted_dataset(root)

    assert {item["label"] for item in splits["train"]} == {0.0, 1.0}
    assert {item["class_name"] for item in splits["train"]} == {
        "benign",
        "malicious",
    }


def test_delete_apks_removes_cached_apk(tmp_path, monkeypatch):
    record = _record(tmp_path)
    _write_report(_analysis_path(tmp_path, "train", record))
    monkeypatch.setattr("nativespecter.training.analyze_apk", _fail_if_called)

    analyses = prepare_analyses(
        [record], "train", tmp_path, delete_apks=True
    )

    assert len(analyses) == 1
    assert not record["path"].exists()


def test_apk_kept_by_default_when_cached(tmp_path, monkeypatch):
    record = _record(tmp_path)
    _write_report(_analysis_path(tmp_path, "train", record))
    monkeypatch.setattr("nativespecter.training.analyze_apk", _fail_if_called)

    analyses = prepare_analyses([record], "train", tmp_path)

    assert len(analyses) == 1
    assert record["path"].exists()


def test_delete_apks_removes_freshly_analyzed_apk(tmp_path, monkeypatch):
    record = _record(tmp_path)

    def fake_analyze(*args, **kwargs):
        return _analysis(), None

    monkeypatch.setattr("nativespecter.training.analyze_apk", fake_analyze)

    analyses = prepare_analyses(
        [record], "train", tmp_path, delete_apks=True
    )

    assert len(analyses) == 1
    assert not record["path"].exists()


def test_delete_apks_removes_bad_zip_apk(tmp_path, monkeypatch):
    record = _record(tmp_path)

    def fake_analyze(*args, **kwargs):
        raise ValueError("Not a valid APK/container ZIP: sample.apk")

    monkeypatch.setattr("nativespecter.training.analyze_apk", fake_analyze)

    analyses = prepare_analyses(
        [record], "train", tmp_path, delete_apks=True
    )

    assert analyses == []
    assert not record["path"].exists()


def test_delete_apks_removes_apk_on_any_analysis_failure(tmp_path, monkeypatch):
    record = _record(tmp_path)

    def fake_analyze(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("nativespecter.training.analyze_apk", fake_analyze)

    analyses = prepare_analyses(
        [record], "train", tmp_path, delete_apks=True
    )

    assert analyses == []
    assert not record["path"].exists()


def test_failed_apk_kept_by_default(tmp_path, monkeypatch):
    record = _record(tmp_path)

    def fake_analyze(*args, **kwargs):
        raise ValueError("Not a valid APK/container ZIP: sample.apk")

    monkeypatch.setattr("nativespecter.training.analyze_apk", fake_analyze)

    analyses = prepare_analyses([record], "train", tmp_path)

    assert analyses == []
    assert record["path"].exists()


def test_split_only_analysis_tree_is_discovered_without_class_dirs(tmp_path):
    root = tmp_path / "analyses"
    for split in ("train", "validation", "test"):
        for digest, label, class_name in (
            ("benign-digest", 0.0, "benign"),
            ("malicious-digest", 1.0, "malicious"),
        ):
            analysis = _analysis()
            analysis["sample_label"] = label
            analysis["dataset_class"] = class_name
            _write_report(
                root
                / split
                / digest
                / "modular"
                / "analysis"
                / "training.json",
                analysis,
            )

    splits = discover_pre_split_extracted_dataset(root)

    assert {item["label"] for item in splits["train"]} == {0.0, 1.0}
    assert {item["class_name"] for item in splits["train"]} == {
        "benign",
        "malicious",
    }
