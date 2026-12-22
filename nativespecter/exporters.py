
from __future__ import annotations

import json
import gzip
from pathlib import Path
from typing import Any


CANONICAL_ANALYSIS_KEYS = (
    "findings",
    "functions",
    "edges",
    "unified_graph",
    "candidate_paths",
    "candidate_graph",
    "behavior_subgraph",
    "permissions",
    "components",
)


_REMOVED_FLOW_REPORT_FIELDS = {
    "flow_status", "proof_level", "byte_flow_detected", "byte_flow",
}
_INSTRUCTION_KEYS = {
    "instruction", "instructions", "instruction_addresses",
    "assembly", "disassembly", "instruction_text",
}


def _strip_report_fields(value: Any) -> Any:
    """Remove bulky/deprecated fields from consumer-facing reports."""
    if isinstance(value, dict):
        return {
            key: _strip_report_fields(child)
            for key, child in value.items()
            if key not in _REMOVED_FLOW_REPORT_FIELDS
            and key not in _INSTRUCTION_KEYS
        }
    if isinstance(value, list):
        return [_strip_report_fields(item) for item in value]
    return value


def strip_removed_flow_report_fields(value):
    """Compatibility helper used by the decomposed report writer."""
    if isinstance(value, dict):
        return {
            key: strip_removed_flow_report_fields(child)
            for key, child in value.items()
            if key not in _REMOVED_FLOW_REPORT_FIELDS
        }
    if isinstance(value, list):
        return [strip_removed_flow_report_fields(item) for item in value]
    return value


def compact_candidate_path(path):
    """Keep the path evidence needed by reports and model inference."""
    if not isinstance(path, dict):
        return path
    return _strip_report_fields(path)


def compact_analysis(result: dict[str, Any]) -> dict[str, Any]:
    """Build the model-compatible compact analysis view.

    Unlike the legacy fast-static exporter, this preserves the persisted
    behavior and candidate graphs consumed by the current checkpoint.
    """
    if not isinstance(result, dict):
        raise TypeError("Analysis result must be a dictionary.")
    path_fields = {
        "path_id", "nodes", "source", "sink", "boundary",
        "boundary_evidence", "data_flow", "sink_semantics",
        "alias_analysis", "path_role", "path_role_reason",
        "execution_evidence", "persistence_evidence", "reachability",
        "localization_score", "localized_nodes", "localized_methods",
        "localized_classes",
        "path_label", "malicious", "label", "route_exact",
        "edge_ambiguity_count",
    }
    top_level_fields = {
        "schema_version", "input", "backend", "native_backend",
        "training_sample", "sample_label",
        "manifest", "permissions", "components", "behavior_subgraph",
        "candidate_graph", "source_sink_graph", "findings",
        "candidate_paths", "detection_paths", "static_flow",
    }
    compact = {
        key: _strip_report_fields(value)
        for key, value in result.items()
        if key in top_level_fields
    }
    for key in ("candidate_paths", "detection_paths"):
        paths = compact.get(key)
        if isinstance(paths, list):
            compact[key] = [
                {
                    path_key: path_value
                    for path_key, path_value in path.items()
                    if path_key in path_fields
                }
                for path in paths
                if isinstance(path, dict)
            ]
    compact.setdefault("permissions", [])
    compact.setdefault("components", [])
    compact.setdefault("behavior_subgraph", {})
    compact.setdefault("candidate_graph", {})
    return compact


def write_json(
    result: dict[str, Any],
    output_path: str | Path,
    validate: bool = True,
    compact: bool = False,
) -> Path:
    """
    Save the complete canonical analysis.json.

    Preserves all analysis fields and their contents while using compact
    JSON separators to reduce disk usage. No filtering, path reduction, or
    graph reconstruction is performed.
    """

    if not isinstance(result, dict):
        raise TypeError("Analysis result must be a dictionary.")

    if validate:
        missing = [
            key
            for key in CANONICAL_ANALYSIS_KEYS
            if key not in result
        ]

        if missing:
            raise ValueError(
                "Cannot save incomplete canonical analysis. "
                f"Missing fields: {', '.join(missing)}"
            )

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    opener = gzip.open if output_path.suffix == ".gz" else open
    with opener(output_path, "wt", encoding="utf-8") as file:
        json.dump(
            _strip_report_fields(result) if compact else result,
            file,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        )
        file.write("\n")

    return output_path
