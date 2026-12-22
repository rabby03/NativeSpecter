"""Shared helpers for the train and single-APK detection pipelines."""

from __future__ import annotations

import json
from pathlib import Path

from .inventory import load_inventory
from .evidence import classify_sink_device_egress, score_path_evidence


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
    scored_items = list(prediction.get("path_scores", []) or [])
    candidate_only = not scored_items and bool(analysis.get("candidate_paths"))
    if candidate_only:
        # Keep review-only routes visible when the strict detection set is
        # empty. They are not model verdicts, but hiding them loses useful
        # source/sink, native, and endpoint context.
        scored_items = []
        for path in analysis.get("candidate_paths", []):
            if not isinstance(path, dict):
                continue
            evidence_score, evidence_reasons = score_path_evidence(path)
            boundary_evidence = path.get("boundary_evidence")
            data_flow = path.get("data_flow")
            evidence_available = bool(
                (isinstance(boundary_evidence, dict) and boundary_evidence)
                or (isinstance(data_flow, dict) and data_flow)
            )
            scored_items.append({
                **path,
                "model_malicious": False,
                "malicious": False,
                "candidate_only": True,
                "presentation_confidence": "low",
                "evidence_score": evidence_score,
                "evidence_probability": evidence_score / 100.0,
                "evidence_available": evidence_available,
                "evidence_reasons": evidence_reasons,
                "model_probability": None,
                "malicious_probability": None,
                "threshold_crossed": False,
            })
    paths = []
    for item in scored_items:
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
            "candidate_only": bool(item.get("candidate_only", candidate_only)),
            "model_probability": item.get("model_probability"),
            "malicious_probability": item.get("malicious_probability"),
            "evidence_score": item.get("evidence_score"),
            "evidence_probability": item.get("evidence_probability"),
            "evidence_available": item.get("evidence_available", False),
            "evidence_reasons": item.get("evidence_reasons", []),
            "presentation_confidence": item.get("presentation_confidence", "low"),
            "threshold_crossed": item.get("threshold_crossed", False),
            "localization_score": item.get("localization_score", 0.0),
            "localized_nodes": item.get("localized_nodes", []),
            "localized_methods": item.get("localized_methods", []),
            "localized_classes": item.get("localized_classes", []),
            "nodes": item.get("nodes", []),
            "hops": max(0, len(item.get("nodes", [])) - 1),
            "source": {
                "api": source.get("api"),
                "symbol": source.get("symbol"),
                "category": source.get("category"),
                "catalog_match": source.get("catalog_match", {}),
                "description": source.get("description")
                or source_original.get("description")
                or source_info.get("description"),
            },
            "sink": {
                "api": sink.get("api"),
                "symbol": sink.get("symbol"),
                "category": sink.get("category"),
                "catalog_match": sink.get("catalog_match", {}),
                "description": sink.get("description")
                or sink_original.get("description")
                or sink_info.get("description"),
            },
            "network_endpoints": item.get("network_endpoints") or evidence.get(
                "network_endpoints", {"urls": [], "ip_addresses": []}
            ),
            "data_leaves_app": boundary.get("data_leaves_app"),
            "data_leaves_device": data_leaves_device,
            "egress_tier": boundary.get("egress_tier", "low"),
            "channel": boundary.get("channel"),
            "boundary_state": boundary.get("boundary_state"),
            "sink_semantics": item.get("sink_semantics", {}),
            "execution_evidence": item.get("execution_evidence", {}),
            "persistence_evidence": item.get("persistence_evidence", {}),
            "potential_exfiltration": inferred_exfiltration,
            "data_flow_candidate": evidence.get("data_flow_candidate"),
            "evidence_level": evidence.get("evidence_level"),
        })
    behavior_nodes = (analysis.get("behavior_subgraph", {}) or {}).get("nodes", [])
    behavior_edges = (analysis.get("behavior_subgraph", {}) or {}).get("edges", [])
    report = {
        "input": analysis.get("input"),
        "verdict": prediction.get("verdict"),
        "malware_probability": prediction.get("probability"),
        "raw_final_probability": prediction.get("raw_final_probability"),
        "evidence_probability": prediction.get("evidence_probability"),
        "evidence_status": prediction.get("evidence_status"),
        "graph_malware_probability": prediction.get("graph_malware_probability"),
        "threshold": prediction.get("threshold"),
        "probability_note": (
            "malware_probability is the final calibrated score; raw_final_probability "
            "is the model final head; graph_malware_probability is the graph head. "
            "When route evidence exists, final = 0.75 * raw_final + 0.25 * evidence."
        ),
        "candidate_path_count": prediction.get("candidate_path_count", len(paths)),
        "review_candidate_path_count": prediction.get(
            "review_candidate_path_count",
            max(0, prediction.get("candidate_path_count", len(paths)) - sum(path["model_malicious"] for path in paths)),
        ),
        "model_malicious_path_count": sum(path["model_malicious"] for path in paths),
        "behavior_summary": {
            "node_count": len(behavior_nodes),
            "edge_count": len(behavior_edges),
            "native_function_count": sum(
                isinstance(node, dict) and node.get("entity_type") == "native_function"
                for node in behavior_nodes
            ),
            "java_method_count": sum(
                isinstance(node, dict) and node.get("entity_type") == "java_method"
                for node in behavior_nodes
            ),
            "source_count": sum(
                isinstance(node, dict) and node.get("entity_type") == "source"
                for node in behavior_nodes
            ),
            "sink_count": sum(
                isinstance(node, dict) and node.get("entity_type") == "sink"
                for node in behavior_nodes
            ),
            "permission_count": len((analysis.get("manifest", {}) or {}).get("permissions", [])),
            "component_count": len((analysis.get("manifest", {}) or {}).get("components", [])),
        },
        "paths": paths,
        "candidate_graph": prediction.get("candidate_graph", analysis.get("candidate_graph", {})),
        "source_sink_graph": prediction.get("source_sink_graph", analysis.get("source_sink_graph", {})),
        "note": "Static candidate routes are model evidence; candidate_only routes are review context and not model verdicts. data_leaves_device is explicit egress evidence.",
    }
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report
