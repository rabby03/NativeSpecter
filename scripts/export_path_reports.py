#!/usr/bin/env python3
"""Export readable candidate-path evidence from an analysis and prediction."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nativespecter.inventory import load_inventory
from nativespecter.evidence import classify_sink_boundary, classify_sink_device_egress


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis", required=True, type=Path)
    parser.add_argument("--prediction", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    analysis = json.loads(args.analysis.read_text(encoding="utf-8"))
    prediction = json.loads(args.prediction.read_text(encoding="utf-8"))
    scored = prediction.get("path_scores", [])
    original = analysis.get("candidate_paths", [])
    by_nodes = {tuple(path.get("nodes", [])): path for path in original}
    catalog = {}
    for kind in ("sources", "sinks"):
        for item in load_inventory(kind):
            catalog[item.get("api")] = item

    paths = []
    for item in scored:
        evidence = item.get("data_flow", {}) or {}
        boundary = item.get("boundary_evidence", {}) or {}
        source = item.get("source", {}) or {}
        sink = item.get("sink", {}) or {}
        original_path = by_nodes.get(tuple(item.get("nodes", [])), {})
        source_catalog = catalog.get(source.get("api"), {})
        sink_catalog = catalog.get(sink.get("api"), {})
        leaves_app = boundary.get("data_leaves_app")
        if leaves_app is None:
            leaves_app, _ = classify_sink_boundary(sink)
        leaves_device = boundary.get("data_leaves_device")
        if leaves_device is None:
            leaves_device, _ = classify_sink_device_egress(sink)
        inferred_exfiltration = (
            leaves_device is True
            or (isinstance(item.get("evidence_score"), (int, float))
                and item.get("evidence_score") >= 80)
        )
        paths.append({
            "path_id": item.get("path_id"),
            "model_malicious": bool(item.get("malicious", False)),
            "malicious_probability": item.get("malicious_probability"),
            "evidence_score": item.get("evidence_score"),
            "evidence_probability": item.get("evidence_probability"),
            "presentation_confidence": item.get("presentation_confidence", "low"),
            "threshold_crossed": item.get("threshold_crossed", False),
            "nodes": item.get("nodes", []),
            "hops": max(0, len(item.get("nodes", [])) - 1),
            "source": {
                "api": source.get("api"),
                "symbol": source.get("symbol"),
                "category": source.get("category"),
                "description": source.get("description") or original_path.get("source", {}).get("description") or source_catalog.get("description"),
            },
            "sink": {
                "api": sink.get("api"),
                "symbol": sink.get("symbol"),
                "category": sink.get("category"),
                "description": sink.get("description") or original_path.get("sink", {}).get("description") or sink_catalog.get("description"),
            },
            "data_leaves_app": leaves_app,
            "data_leaves_device": leaves_device,
            "channel": boundary.get("channel"),
            "boundary_state": boundary.get("boundary_state"),
            "sink_semantics": item.get("sink_semantics", {}),
            "evidence_reasons": item.get("evidence_reasons", []),
            "potential_exfiltration": inferred_exfiltration,
            "data_flow_candidate": evidence.get("data_flow_candidate"),
            "evidence_level": evidence.get("evidence_level"),
        })

    malicious_count = sum(path["model_malicious"] for path in paths)
    candidate_count = prediction.get("candidate_path_count", len(paths))
    report = {
        "input": analysis.get("input"),
        "verdict": prediction.get("verdict"),
        "malware_probability": prediction.get("probability"),
        "candidate_path_count": candidate_count,
        "review_candidate_path_count": max(0, candidate_count - malicious_count),
        "model_malicious_path_count": malicious_count,
        "paths": paths,
        "note": "These are static candidate routes; data_leaves_device is explicit egress evidence, otherwise evidence_score >= 80 marks potential exfiltration.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output} ({len(paths)} paths)")


if __name__ == "__main__":
    main()
