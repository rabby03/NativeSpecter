"""Shared helpers for the train and single-APK detection pipelines."""

from __future__ import annotations

import json
from pathlib import Path

from .inventory import load_inventory
from .evidence import classify_sink_device_egress


def write_path_report(analysis, prediction, output):
    """Write an evidence-oriented report for every model-scored path."""
    catalog = {}
    for kind in ("sources", "sinks"):
        for item in load_inventory(kind):
            catalog[item.get("api")] = item
    original = {
        tuple(path.get("nodes", [])): path
        for path in analysis.get("candidate_paths", [])
        if isinstance(path, dict)
    }
    paths = []
    for item in prediction.get("path_scores", []):
        evidence = item.get("data_flow", {}) or {}
        boundary = item.get("boundary_evidence", {}) or {}
        source = item.get("source", {}) or {}
        sink = item.get("sink", {}) or {}
        source_original = original.get(tuple(item.get("nodes", [])), {}).get("source", {})
        sink_original = original.get(tuple(item.get("nodes", [])), {}).get("sink", {})
        source_info = catalog.get(source.get("api"), {})
        sink_info = catalog.get(sink.get("api"), {})
        evidence_score = item.get("evidence_score")
        data_leaves_device = boundary.get("data_leaves_device")
        if data_leaves_device is None:
            data_leaves_device, _ = classify_sink_device_egress(sink)
        inferred_exfiltration = (
            data_leaves_device is True
            or (isinstance(evidence_score, (int, float)) and evidence_score >= 80)
        )
        paths.append({
            "path_id": item.get("path_id"),
            "model_malicious": bool(item.get("malicious", False)),
            "model_probability": item.get("model_probability"),
            "malicious_probability": item.get("malicious_probability"),
            "evidence_score": item.get("evidence_score"),
            "evidence_probability": item.get("evidence_probability"),
            "evidence_reasons": item.get("evidence_reasons", []),
            "presentation_confidence": item.get("presentation_confidence", "low"),
            "threshold_crossed": item.get("threshold_crossed", False),
            "nodes": item.get("nodes", []),
            "hops": max(0, len(item.get("nodes", [])) - 1),
            "source": {
                "api": source.get("api"),
                "symbol": source.get("symbol"),
                "category": source.get("category"),
                "description": source.get("description")
                or source_original.get("description")
                or source_info.get("description"),
            },
            "sink": {
                "api": sink.get("api"),
                "symbol": sink.get("symbol"),
                "category": sink.get("category"),
                "description": sink.get("description")
                or sink_original.get("description")
                or sink_info.get("description"),
            },
            "data_leaves_app": boundary.get("data_leaves_app"),
            "data_leaves_device": data_leaves_device,
            "channel": boundary.get("channel"),
            "boundary_state": boundary.get("boundary_state"),
            "sink_semantics": item.get("sink_semantics", {}),
            "potential_exfiltration": inferred_exfiltration,
            "data_flow_candidate": evidence.get("data_flow_candidate"),
            "evidence_level": evidence.get("evidence_level"),
        })
    report = {
        "input": analysis.get("input"),
        "verdict": prediction.get("verdict"),
        "malware_probability": prediction.get("probability"),
        "graph_malware_probability": prediction.get("graph_malware_probability"),
        "candidate_path_count": prediction.get("candidate_path_count", len(paths)),
        "model_malicious_path_count": sum(path["model_malicious"] for path in paths),
        "paths": paths,
        "candidate_graph": prediction.get("candidate_graph", analysis.get("candidate_graph", {})),
        "source_sink_graph": prediction.get("source_sink_graph", analysis.get("source_sink_graph", {})),
        "note": "Static candidate routes are model evidence; data_leaves_device is explicit egress evidence, otherwise evidence_score >= 80 marks potential exfiltration.",
    }
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
