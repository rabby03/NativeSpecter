"""Dependency-free calibration for reviewed static evidence scores.

Calibration is deliberately separate from the model probability.  It converts
the auditable 0--100 route-evidence score into an empirical probability using
reviewed path labels, without changing the score weights or claiming runtime
taint proof.
"""

from __future__ import annotations

from .evidence import score_path_evidence


def _label(record):
    for key in ("path_label", "label", "malicious"):
        value = record.get(key) if isinstance(record, dict) else None
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, (int, float)) and value in (0, 1):
            return int(value)
        value = str(value or "").strip().lower()
        if value in {"malicious", "malware", "positive", "true", "1"}:
            return 1
        if value in {"benign", "clean", "negative", "false", "0"}:
            return 0
    annotation = record.get("annotation") if isinstance(record, dict) else None
    if isinstance(annotation, dict):
        return _label(annotation)
    return None


def _pava(rows):
    """Pool adjacent violators for non-decreasing calibrated probabilities."""
    blocks = []
    for score, count, positive in rows:
        blocks.append({"score": score, "count": count, "positive": positive,
                       "mean": positive / count})
        while len(blocks) >= 2 and blocks[-2]["mean"] > blocks[-1]["mean"]:
            right = blocks.pop()
            left = blocks.pop()
            count = left["count"] + right["count"]
            positive = left["positive"] + right["positive"]
            blocks.append({"score": right["score"], "count": count,
                           "positive": positive, "mean": positive / count})
    return blocks


def fit_evidence_calibration(records):
    """Fit an isotonic score-to-probability curve from reviewed path records.

    Records must contain a candidate path and a binary ``path_label``,
    ``label``, ``malicious``, or annotation equivalent.  The returned object
    is JSON-serializable and can be stored as a validation artifact.
    """
    rows = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        label = _label(record)
        if label is None:
            continue
        score = score_path_evidence(record)[0]
        rows.append((float(score), label))
    rows.sort(key=lambda item: item[0])
    sample_count = len(rows)
    positive_count = sum(label for _, label in rows)
    # Combine ties before PAVA so each score has one deterministic bin and
    # repeated identical scores cannot create misleading duplicate thresholds.
    grouped = []
    for score, label in rows:
        if grouped and grouped[-1][0] == score:
            previous_score, count, positives = grouped[-1]
            grouped[-1] = (previous_score, count + 1, positives + label)
        else:
            grouped.append((score, 1, label))
    rows = grouped
    if not rows:
        raise ValueError("At least one reviewed path label is required")
    blocks = _pava(rows)
    return {
        "schema_version": "1.0",
        "method": "isotonic_regression",
        "score_min": 0,
        "score_max": 100,
        "sample_count": sample_count,
        "positive_count": positive_count,
        "bins": [
            {"max_score": block["score"], "probability": block["mean"],
             "sample_count": block["count"], "positive_count": block["positive"]}
            for block in blocks
        ],
    }


def calibrated_evidence_probability(score, calibration):
    """Map one raw evidence score through a fitted calibration artifact."""
    if not isinstance(calibration, dict) or not calibration.get("bins"):
        return max(0.0, min(1.0, float(score) / 100.0))
    value = max(0.0, min(100.0, float(score)))
    for item in calibration["bins"]:
        if value <= float(item["max_score"]):
            return max(0.0, min(1.0, float(item["probability"])))
    return max(0.0, min(1.0, float(calibration["bins"][-1]["probability"])))
