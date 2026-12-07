"""Build a compact, auditable dataset of source-to-sink candidate paths.

The output is deliberately a candidate-path dataset, not a claim that every
path is malicious or that static analysis proves byte-level data flow. Sample
labels are kept separate from heuristic behavior categories.
"""

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nativespecter.evidence import sink_semantics
DEFAULT_ANALYSIS = ROOT / "hashed-apk-fast/modular/analysis/analysis.json"
DEFAULT_OUTPUT = ROOT / "hashed-apk-fast/modular/training/candidate_paths.json"


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def _stable_id(prefix, value):
    return f"{prefix}_{_sha256_bytes(value.encode('utf-8'))[:16]}"


def _basename(value):
    return Path(value).name if value else None


def _put(record, key, value):
    """Add only meaningful values to keep the output compact."""
    if value is None or value == "" or value == []:
        return
    record[key] = value


def _inventory_hash():
    digest = hashlib.sha256()
    for name in ("sources.json", "sinks.json"):
        path = ROOT / "nativespecter" / "data" / name
        digest.update(name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _load_provenance(analysis_path):
    provenance_path = Path(analysis_path).parents[1] / "core" / "provenance.json"
    if not provenance_path.is_file():
        return {}
    return _read_json(provenance_path)


def _endpoint(endpoint, node, role):
    endpoint = endpoint or {}
    node = node or {}
    record = {"symbol": endpoint.get("symbol") or node.get("id")}
    for key in ("api", "category", "api_type", "api_domain", "api_library"):
        _put(record, key, endpoint.get(key))
    _put(record, "taint_parameter", endpoint.get("taint_parameter"))
    return record


def _semantic_role(endpoint, role, channel):
    """Classify the endpoint without treating setup APIs as payload sinks."""
    endpoint = endpoint or {}
    if role == "sink":
        semantic = sink_semantics(endpoint)
        if semantic:
            return semantic["role"]
    text = " ".join(str(endpoint.get(key, "")) for key in ("symbol", "api", "category")).lower()
    setup_apis = ("accept", "bind", "connect", "getaddrinfo", "listen", "setsockopt", "shutdown", "socket")
    if any(api in text for api in setup_apis):
        return "connection_setup"
    if role == "source":
        if any(token in text for token in ("read", "recv", "input", "capture", "collect", "getstring")):
            return "payload_input"
        return "source_or_control_input"
    if channel == "network_output" or any(token in text for token in ("exfiltration", "networkoutput", "output")):
        return "payload_output"
    if any(token in text for token in ("persist", "file", "storage", "write")):
        return "persistence"
    if any(token in text for token in ("exec", "load", "shell", "process")):
        return "execution"
    return "other_sink"


def _node_record(node_id, node, roles):
    node = node or {}
    record = {"id": node_id, "roles": sorted(roles)}
    for key in ("language", "container", "api_type", "api_domain"):
        _put(record, key, node.get(key))
    _put(record, "file", _basename(node.get("file")))
    _put(record, "is_external", node.get("is_external"))
    return record


def _compact_edge(raw, caller, callee):
    raw = raw or {}
    edge_id = raw.get("id") or _stable_id("e", json.dumps(
        [caller, callee, raw.get("kind", "call"), raw.get("site"), raw.get("resolution")],
        separators=(",", ":"), sort_keys=True,
    ))
    record = {"id": edge_id, "from": caller, "to": callee}
    for key in ("kind", "direction", "resolution", "confidence", "site"):
        _put(record, key, raw.get(key))
    return record


def _build_edge_index(analysis):
    index = defaultdict(list)
    unified_edges = analysis.get("unified_graph", {}).get("edges", [])
    raw_edges = unified_edges or analysis.get("edges", [])
    for raw in raw_edges:
        caller = raw.get("caller", raw.get("from"))
        callee = raw.get("callee", raw.get("to"))
        if caller and callee:
            index[(caller, callee)].append(_compact_edge(raw, caller, callee))
    for values in index.values():
        values.sort(key=lambda item: item["id"])
    return index


def _path_features(path, nodes_by_id):
    data_flow = path.get("data_flow") or {}
    boundary = path.get("boundary_evidence") or {}
    alias = path.get("alias_analysis") or {}
    source = path.get("source") or {}
    sink = path.get("sink") or {}
    route = path.get("nodes", [])
    channel = boundary.get("channel", "unknown")
    languages = [nodes_by_id.get(node, {}).get("language") for node in route]
    languages = [value for value in languages if value]
    features = {
        "length": max(0, len(route) - 1),
        "languages": sorted(set(languages)),
        "native_node_count": sum(value == "native" for value in languages),
        "java_node_count": sum(value == "java" for value in languages),
        "jni_boundary_count": alias.get("jni_boundary_count", 0),
        "boundary": path.get("boundary"),
        "source_category": source.get("category"),
        "sink_category": sink.get("category"),
        "external_channel": channel,
        "source_role": _semantic_role(source, "source", channel),
        "sink_role": _semantic_role(sink, "sink", channel),
        "data_leaves_app": boundary.get("data_leaves_app", "unknown"),
        "data_leaves_device": boundary.get("data_leaves_device", "unknown"),
        "static_flow_candidate": data_flow.get("data_flow_candidate", data_flow.get("data_flow_supported", False)),
        "flow_status": data_flow.get("flow_status", path.get("flow_status", "unknown")),
        "proof_level": data_flow.get("proof_level", "call_path"),
        "evidence_level": data_flow.get("evidence_level", path.get("evidence_level", "unknown")),
        "confidence": data_flow.get("confidence", "unknown"),
        "potential_exfiltration": (
            data_flow.get("data_flow_supported") is True
            and boundary.get("data_leaves_device") is True
        ),
        "byte_flow_detected": data_flow.get("byte_flow_detected", False),
    }
    unresolved = data_flow.get("unresolved_reasons", [])
    if unresolved:
        features["unresolved_reasons"] = sorted(set(unresolved))
    return {key: value for key, value in features.items() if value is not None}


def _provisional_behavior(features):
    """Return a semantic review label, never a malware ground-truth label."""
    sink_role = features.get("sink_role")
    channel = features.get("external_channel")
    category = str(features.get("sink_category", "")).lower()
    if sink_role == "connection_setup":
        return "network_setup_candidate"
    if channel == "network_output" or "exfiltration" in category:
        return "network_output_candidate"
    if sink_role == "persistence":
        return "persistence_candidate"
    if sink_role == "execution":
        return "execution_candidate"
    if "keylogger" in category or "buffer" in category:
        return "keylogging_or_buffering_candidate"
    if "device_control" in category or "ioctl" in category:
        return "device_control_candidate"
    return "sink_behavior_candidate"


def build_dataset(analysis, analysis_path, split="unassigned", sample_label=None,
                  sample_class=None, sample_family=None):
    unified_nodes = {
        item.get("id") or item.get("name"): item
        for item in analysis.get("unified_graph", {}).get("nodes", [])
        if item.get("id") or item.get("name")
    }
    # analysis.json is intentionally kept compatible with older consumers and
    # may omit unified_graph.  Function records still carry the location and
    # language metadata needed by the compact dataset.
    for item in analysis.get("functions", []):
        if isinstance(item, dict) and item.get("name"):
            unified_nodes.setdefault(item["name"], item)
    paths = analysis.get("candidate_paths", [])
    edge_index = _build_edge_index(analysis)
    roles = defaultdict(set)
    path_records = []
    selected_edges = {}

    provenance = _load_provenance(analysis_path)
    artifact_sha256 = provenance.get("input_sha256")
    if not artifact_sha256 and analysis.get("input") and Path(analysis["input"]).is_file():
        artifact_sha256 = _sha256_file(analysis["input"])
    sample_id = artifact_sha256 or Path(analysis.get("input", "sample.apk")).stem
    explicit_user_label = any(
        value is not None for value in (sample_label, sample_class, sample_family)
    )
    sample_label = sample_label if sample_label is not None else analysis.get("sample_label") or "unlabeled"
    sample_class = sample_class if sample_class is not None else analysis.get("sample_class")
    sample_family = sample_family if sample_family is not None else analysis.get("sample_family")

    for path in paths:
        route = list(path.get("nodes", []))
        if len(route) < 2:
            continue
        source = path.get("source") or {}
        sink = path.get("sink") or {}
        source_id = source.get("symbol") or route[0]
        sink_id = sink.get("symbol") or route[-1]
        roles[source_id].add("source")
        roles[sink_id].add("sink")
        for node_id in route:
            roles[node_id].add("intermediate")

        edge_hops = []
        for caller, callee in zip(route, route[1:]):
            candidates = edge_index.get((caller, callee), [])
            traversal = "forward"
            # Candidate routes are represented as source -> common caller ->
            # sink.  The first hop is often the reverse of the stored
            # caller -> callee edge because the source is reached backwards.
            if not candidates:
                candidates = edge_index.get((callee, caller), [])
                traversal = "reverse" if candidates else "unresolved"
            for edge in candidates:
                selected_edges[edge["id"]] = edge
            edge_hops.append({
                "from": caller,
                "to": callee,
                "edge_ids": [edge["id"] for edge in candidates],
                "traversal": traversal,
            })

        path_key = json.dumps([source_id, sink_id, route], separators=(",", ":"))
        path_id = _stable_id("path", f"{sample_id}:{path_key}")
        source_node = unified_nodes.get(source_id, {})
        sink_node = unified_nodes.get(sink_id, {})
        edge_ambiguity_count = sum(len(hop["edge_ids"]) > 1 for hop in edge_hops)
        route_exact = all(len(hop["edge_ids"]) == 1 for hop in edge_hops)
        features = _path_features(path, unified_nodes)
        compact_route_exact = path.get("route_exact")
        compact_ambiguity = path.get("edge_ambiguity_count")
        features.update({
            "route_exact": (compact_route_exact
                            if isinstance(compact_route_exact, bool) else route_exact),
            "edge_ambiguity_count": (compact_ambiguity
                                      if isinstance(compact_ambiguity, int)
                                      else edge_ambiguity_count),
        })
        behavior = _provisional_behavior(features)
        behavior_confidence = (
            "medium" if features["route_exact"] and features["static_flow_candidate"] else "low"
        )
        path_records.append({
            "path_id": path_id,
            "source": _endpoint(source, source_node, "source"),
            "sink": _endpoint(sink, sink_node, "sink"),
            "route": route,
            "features": features,
            "behavior": behavior,
            "behavior_confidence": behavior_confidence,
            "behavior_source": "user_supplied_sample_label" if explicit_user_label else "static_catalog_heuristic",
        })

    nodes = {}
    for node_id in sorted(roles):
        nodes[node_id] = _node_record(node_id, unified_nodes.get(node_id), roles[node_id])

    summary = {
        "path_count": len(path_records),
        "route_exact_count": sum(item["features"]["route_exact"] for item in path_records),
        "path_lengths": dict(sorted(Counter(item["features"]["length"] for item in path_records).items())),
        "channels": dict(sorted(Counter(item["features"]["external_channel"] for item in path_records).items())),
        "flow_statuses": dict(sorted(Counter(item["features"]["flow_status"] for item in path_records).items())),
        "provisional_behaviors": dict(sorted(Counter(item["behavior"] for item in path_records).items())),
        "training_ready": False,
        "training_note": "Add reviewed path annotations and negative examples before supervised training.",
    }

    return {
        "schema_version": "2.2",
        "kind": "compact_candidate_path_training",
        "sample": {
            "sample_id": sample_id,
            "artifact_sha256": artifact_sha256,
            "input_name": Path(analysis.get("input", "sample.apk")).name,
            "sample_label": sample_label,
            "sample_class": sample_class,
            "sample_family": sample_family,
            "split": split,
            "permissions": sorted(analysis.get("manifest", {}).get("permissions", [])),
            "statistics": analysis.get("statistics", {}),
        },
        "provenance": {
            "backend": analysis.get("backend"),
            "analysis_schema": analysis.get("schema_version"),
            "inventory_sha256": _inventory_hash(),
            "analysis_sha256": _sha256_file(analysis_path),
            "analysis_created_utc": provenance.get("created_utc"),
        },
        "paths": sorted(path_records, key=lambda item: item["path_id"]),
        "summary": summary,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build compact candidate-path training JSON")
    parser.add_argument("--analysis", type=Path, default=DEFAULT_ANALYSIS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--split", default="unassigned", choices=["train", "validation", "test", "unassigned"])
    parser.add_argument("--sample-label", choices=["benign", "malicious", "suspicious", "needs_review"])
    parser.add_argument("--sample-class")
    parser.add_argument("--sample-family")
    args = parser.parse_args(argv)

    dataset = build_dataset(
        _read_json(args.analysis), args.analysis, args.split,
        args.sample_label, args.sample_class, args.sample_family,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output} ({dataset['summary']['path_count']} compact paths)")


if __name__ == "__main__":
    main()
