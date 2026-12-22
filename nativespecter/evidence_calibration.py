
"""Calibration for reviewed static route-evidence scores.

Calibration is deliberately separate from the graph-model probability.
It maps an auditable 0--100 route-evidence score to an empirical
probability using independently reviewed candidate-path labels.

Important:
- Fit only on a dedicated calibration/validation split.
- Never fit on the final test set.
- Calibration does not prove runtime execution or byte-level taint flow.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

from .evidence import score_path_evidence


SCHEMA_VERSION = "1.1"

# Fields that indicate a record contains a candidate path.
_PATH_FIELDS = {
    "path",
    "candidate_path",
    "path_nodes",
    "path_edges",
    "nodes",
    "edges",
    "route",
    "functions",
    "steps",
}

# A source and sink together also identify a candidate route.
_SOURCE_FIELDS = {
    "source",
    "source_node",
    "source_api",
    "source_name",
}

_SINK_FIELDS = {
    "sink",
    "sink_node",
    "sink_api",
    "sink_name",
}


def _nonempty(value: Any) -> bool:
    """Return whether a path-related value contains usable information."""
    if value is None:
        return False
    if isinstance(value, (str, bytes)):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    return True


def _has_candidate_path(record: dict) -> bool:
    """Check whether a reviewed record contains candidate-path evidence."""
    for key in _PATH_FIELDS:
        if key in record and _nonempty(record[key]):
            return True

    has_source = any(
        key in record and _nonempty(record[key])
        for key in _SOURCE_FIELDS
    )
    has_sink = any(
        key in record and _nonempty(record[key])
        for key in _SINK_FIELDS
    )

    if has_source and has_sink:
        return True

    # Support common nested path containers.
    for key in ("path_info", "candidate", "route_evidence"):
        nested = record.get(key)
        if isinstance(nested, dict) and _has_candidate_path(nested):
            return True

    return False


def _label(record: dict) -> int | None:
    """Extract a binary reviewed label from supported label fields."""
    for key in ("path_label", "label", "malicious"):
        value = record.get(key)

        if isinstance(value, bool):
            return int(value)

        if isinstance(value, (int, float)) and value in (0, 1):
            return int(value)

        if isinstance(value, str):
            value = value.strip().lower()

            if value in {
                "malicious", "malware", "positive", "true", "1"
            }:
                return 1

            if value in {
                "benign", "clean", "negative", "false", "0"
            }:
                return 0

    annotation = record.get("annotation")
    if isinstance(annotation, dict) and annotation is not record:
        return _label(annotation)

    return None


def _validated_score(record: dict) -> float:
    """Calculate and validate the raw evidence score."""
    result = score_path_evidence(record)

    if not isinstance(result, (tuple, list)) or not result:
        raise ValueError(
            "score_path_evidence() must return a tuple/list "
            "whose first element is the score"
        )

    try:
        score = float(result[0])
    except (TypeError, ValueError) as exc:
        raise ValueError("Evidence score is not numeric") from exc

    if not math.isfinite(score):
        raise ValueError("Evidence score must be finite")

    if not 0.0 <= score <= 100.0:
        raise ValueError(
            f"Evidence score must be between 0 and 100; got {score}"
        )

    return score


def _pava(rows: list[tuple[float, int, int]]) -> list[dict]:
    """Pool adjacent violators to obtain non-decreasing probabilities.

    Each input row is:
        (score, sample_count, positive_count)
    """
    blocks = []

    for score, count, positive in rows:
        if count <= 0 or not 0 <= positive <= count:
            raise ValueError("Invalid PAVA bin counts")

        blocks.append({
            "score": score,
            "count": count,
            "positive": positive,
            "mean": positive / count,
        })

        while (
            len(blocks) >= 2
            and blocks[-2]["mean"] > blocks[-1]["mean"]
        ):
            right = blocks.pop()
            left = blocks.pop()

            merged_count = left["count"] + right["count"]
            merged_positive = (
                left["positive"] + right["positive"]
            )

            blocks.append({
                # The merged block covers through the right boundary.
                "score": right["score"],
                "count": merged_count,
                "positive": merged_positive,
                "mean": merged_positive / merged_count,
            })

    return blocks


def fit_evidence_calibration(
    records: Iterable[dict],
    *,
    min_samples: int = 20,
) -> dict:
    """Fit an isotonic score-to-probability calibration artifact.

    Each accepted record must contain:
      - a candidate path or source/sink pair;
      - a binary reviewed label;
      - sufficient information for score_path_evidence().

    Use a dedicated calibration/validation split, not the final test set.

    Args:
        records: Reviewed candidate-path records.
        min_samples: Minimum number of accepted reviewed paths.

    Returns:
        JSON-serializable calibration artifact.

    Raises:
        ValueError: If the data is insufficient or invalid.
    """
    if isinstance(min_samples, bool) or not isinstance(min_samples, int):
        raise ValueError("min_samples must be an integer")

    if min_samples < 2:
        raise ValueError("min_samples must be at least 2")

    rows: list[tuple[float, int]] = []
    skipped = {
        "not_a_record": 0,
        "missing_path": 0,
        "missing_label": 0,
    }

    for record in records or []:
        if not isinstance(record, dict):
            skipped["not_a_record"] += 1
            continue

        if not _has_candidate_path(record):
            skipped["missing_path"] += 1
            continue

        label = _label(record)
        if label is None:
            skipped["missing_label"] += 1
            continue

        score = _validated_score(record)
        rows.append((score, label))

    sample_count = len(rows)

    if sample_count < min_samples:
        raise ValueError(
            f"Insufficient reviewed paths: {sample_count}; "
            f"at least {min_samples} are required"
        )

    positive_count = sum(label for _, label in rows)
    negative_count = sample_count - positive_count

    if positive_count == 0 or negative_count == 0:
        raise ValueError(
            "Calibration requires both malicious and benign "
            "reviewed paths"
        )

    rows.sort(key=lambda item: item[0])

    # Combine identical scores before isotonic regression.
    grouped: list[tuple[float, int, int]] = []

    for score, label in rows:
        if grouped and grouped[-1][0] == score:
            previous_score, count, positives = grouped[-1]
            grouped[-1] = (
                previous_score,
                count + 1,
                positives + label,
            )
        else:
            grouped.append((score, 1, label))

    blocks = _pava(grouped)

    bins = [
        {
            "max_score": float(block["score"]),
            "probability": float(block["mean"]),
            "sample_count": int(block["count"]),
            "positive_count": int(block["positive"]),
        }
        for block in blocks
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "method": "isotonic_regression",
        "score_min": 0.0,
        "score_max": 100.0,
        "sample_count": sample_count,
        "positive_count": positive_count,
        "negative_count": negative_count,
        "skipped_records": skipped,
        "minimum_samples": min_samples,
        "bins": bins,
    }


def _validate_calibration(calibration: dict) -> list[dict]:
    """Validate and return calibration bins."""
    if not isinstance(calibration, dict):
        raise ValueError("Calibration artifact must be a dictionary")

    bins = calibration.get("bins")

    if not isinstance(bins, list) or not bins:
        raise ValueError("Calibration artifact has no valid bins")

    previous_score = -math.inf
    previous_probability = -math.inf

    for index, item in enumerate(bins):
        if not isinstance(item, dict):
            raise ValueError(f"Calibration bin {index} is invalid")

        try:
            score = float(item["max_score"])
            probability = float(item["probability"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"Calibration bin {index} is missing valid values"
            ) from exc

        if not math.isfinite(score) or not 0.0 <= score <= 100.0:
            raise ValueError(
                f"Calibration bin {index} has an invalid score boundary"
            )

        if (
            not math.isfinite(probability)
            or not 0.0 <= probability <= 1.0
        ):
            raise ValueError(
                f"Calibration bin {index} has an invalid probability"
            )

        if score <= previous_score:
            raise ValueError(
                "Calibration bin score boundaries must be strictly increasing"
            )

        if probability < previous_probability:
            raise ValueError(
                "Isotonic probabilities must be non-decreasing"
            )

        previous_score = score
        previous_probability = probability

    return bins


def calibrated_evidence_probability(
    score: float,
    calibration: dict,
) -> float:
    """Map a raw evidence score through a fitted calibration artifact.

    Uses a step-function mapping: the probability of the first bin whose
    max_score is greater than or equal to the supplied score is returned.
    Scores above the final boundary use the final bin's probability.

    This is an empirical calibrated probability, not the graph-model
    probability and not proof of runtime malicious behavior.
    """
    try:
        value = float(score)
    except (TypeError, ValueError) as exc:
        raise ValueError("Evidence score must be numeric") from exc

    if not math.isfinite(value):
        raise ValueError("Evidence score must be finite")

    if not 0.0 <= value <= 100.0:
        raise ValueError("Evidence score must be between 0 and 100")

    bins = _validate_calibration(calibration)

    for item in bins:
        if value <= float(item["max_score"]):
            return float(item["probability"])

    return float(bins[-1]["probability"])
