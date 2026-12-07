import json
from pathlib import Path

from nativespecter.evidence import enrich_paths, score_path_evidence
from nativespecter.evidence_calibration import (
    calibrated_evidence_probability, fit_evidence_calibration,
)


def _corpus():
    return json.loads(Path("tests/fixtures/evidence_regression.json").read_text())


def test_benign_regression_cases_do_not_become_primary_detection():
    for case in _corpus()[:5]:
        path = enrich_paths([case])[0]
        assert path["path_role"] == "review_only"
        assert score_path_evidence(path)[0] < 60


def test_confirmed_egress_regression_cases_are_primary_detection():
    for case in _corpus()[5:]:
        path = enrich_paths([case])[0]
        assert path["path_role"] == "primary_detection"
        assert score_path_evidence(path)[0] >= 80


def test_calibration_is_monotonic_and_json_serializable():
    calibration = fit_evidence_calibration(_corpus())
    probabilities = [
        calibrated_evidence_probability(score, calibration)
        for score in range(0, 101, 5)
    ]
    assert probabilities == sorted(probabilities)
    assert calibration["sample_count"] == 8
