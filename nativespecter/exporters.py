import json
from pathlib import Path
from .graph import build_call_graph, build_candidate_graph, build_source_sink_graph


_REMOVED_FLOW_REPORT_FIELDS = {"flow_status", "proof_level", "byte_flow_detected", "byte_flow"}


def strip_removed_flow_report_fields(value):
    """Remove deprecated flow/byte-flow fields from serialized reports."""
    if isinstance(value, dict):
        return {
            key: strip_removed_flow_report_fields(child)
            for key, child in value.items()
            if key not in _REMOVED_FLOW_REPORT_FIELDS
        }
    if isinstance(value, list):
        return [strip_removed_flow_report_fields(item) for item in value]
    return value


_INSTRUCTION_KEYS = {
    "instruction", "instructions", "instruction_addresses",
    "assembly", "disassembly", "instruction_text",
}


def strip_instruction_fields(value):
    """Return a report-safe copy without assembly/instruction payloads."""
    if isinstance(value, dict):
        return {
            key: strip_instruction_fields(child)
            for key, child in value.items()
            if key not in _INSTRUCTION_KEYS
        }
    if isinstance(value, list):
        return [strip_instruction_fields(item) for item in value]
    return value


def _compact_endpoint(endpoint):
    endpoint = endpoint if isinstance(endpoint, dict) else {}
    keys = (
        "api", "symbol", "category", "api_type", "api_domain", "api_library",
        "library", "taint_parameter", "boundary", "confidence", "context_required",
    )
    return _compact_record(endpoint, keys)


def compact_finding(finding):
    """Keep only fields needed to identify a static source or sink."""
    return _compact_record(finding, (
        "kind", "api", "symbol", "category", "api_type", "api_domain",
        "api_library", "library", "boundary", "confidence", "context_required",
        "taint_parameter",
    ))


def compact_candidate_path(path):
    """Strip instruction and propagation payloads from a candidate route."""
    path = path if isinstance(path, dict) else {}
    flow = path.get("data_flow") if isinstance(path.get("data_flow"), dict) else {}
    boundary = path.get("boundary_evidence") if isinstance(path.get("boundary_evidence"), dict) else {}
    alias = path.get("alias_analysis") if isinstance(path.get("alias_analysis"), dict) else {}
    compact_flow = _compact_record(flow, (
        "data_flow_supported", "data_flow_candidate", "evidence_level",
        "confidence", "potential_exfiltration",
        "sink_arguments", "unresolved_reasons", "flow_basis",
    ))
    compact_boundary = _compact_record(
        boundary, ("data_leaves_app", "data_leaves_device", "channel", "boundary_state")
    )
    external_components = boundary.get("external_components", [])
    if isinstance(external_components, list):
        compact_boundary["external_component_count"] = len(external_components)
    compact_alias = _compact_record(alias, (
        "jni_boundary_count", "jni_bridge", "native_boundary", "confidence",
    ))
    result = {
        "path_id": path.get("path_id"),
        "nodes": path.get("nodes", []),
        "source": _compact_endpoint(path.get("source")),
        "sink": _compact_endpoint(path.get("sink")),
        "boundary": path.get("boundary"),
        "context": path.get("context"),
        "data_flow": compact_flow,
        "boundary_evidence": compact_boundary,
        "sink_semantics": _compact_record(path.get("sink_semantics"), (
            "id", "role", "channel", "leaves_app", "data_bearing", "confidence",
        )),
        "alias_analysis": compact_alias,
    }
    return {key: value for key, value in result.items()
            if value is not None and value != {} and value != []}


def compact_graph(result):
    """Keep the classifier graph in a deduplicated, indexed representation.

    Java method signatures are long and the same signature occurs in many
    edges.  Repeating both endpoint strings in every edge was the main reason
    compact ``analysis.json`` files could exceed their source APK size.  The
    indexed format stores each node name once and edges as integer rows while
    retaining the categorical metadata required by the graph model.
    """
    node_vocab = {field: ["unknown"] for field in ("language", "api_type", "container")}
    node_vocab_index = {field: {"unknown": 0} for field in node_vocab}

    def intern(field, value):
        value = str(value) if value is not None and value != "" else "unknown"
        index = node_vocab_index[field].get(value)
        if index is None:
            index = len(node_vocab[field])
            node_vocab_index[field][value] = index
            node_vocab[field].append(value)
        return index

    nodes = []
    node_index = {}
    for function in result.get("functions", []) or []:
        if not isinstance(function, dict):
            continue
        name = function.get("name") or function.get("id")
        if not name or name in node_index:
            continue
        node_index[name] = len(nodes)
        nodes.append([
            name,
            intern("language", function.get("language")),
            intern("api_type", function.get("api_type")),
            1 if function.get("is_external", False) else 0,
            intern("container", function.get("container") or function.get("library") or
                   function.get("api_library")),
        ])

    edge_vocab = {field: ["unknown"] for field in ("kind", "direction", "resolution")}
    edge_vocab_index = {field: {"unknown": 0} for field in edge_vocab}

    def edge_intern(field, value):
        value = str(value) if value is not None and value != "" else "unknown"
        index = edge_vocab_index[field].get(value)
        if index is None:
            index = len(edge_vocab[field])
            edge_vocab_index[field][value] = index
            edge_vocab[field].append(value)
        return index

    edges = []
    for edge in result.get("edges", []) or []:
        if not isinstance(edge, dict):
            continue
        caller = edge.get("caller", edge.get("from"))
        callee = edge.get("callee", edge.get("to"))
        if caller not in node_index or callee not in node_index:
            continue
        edges.append([
            node_index[caller], node_index[callee],
            edge_intern("kind", edge.get("kind", "call")),
            edge_intern("direction", edge.get("direction")),
            edge_intern("resolution", edge.get("resolution")),
        ])
    return {
        "encoding": "indexed_v1",
        "node_fields": ["name", "language", "api_type", "is_external", "container"],
        "node_vocab": node_vocab,
        "nodes": nodes,
        "edge_fields": ["caller", "callee", "kind", "direction", "resolution"],
        "edge_vocab": edge_vocab,
        "edges": edges,
    }


def compact_analysis(result):
    """Build the small static report used by the default analysis mode."""
    manifest = result.get("manifest") if isinstance(result.get("manifest"), dict) else {}
    compact_manifest = {
        "permissions": manifest.get("permissions", []),
        "components": manifest.get("components", []),
    }
    edge_counts = {}
    for edge in result.get("edges", []):
        caller = edge.get("caller", edge.get("from"))
        callee = edge.get("callee", edge.get("to"))
        if caller and callee:
            edge_counts[(caller, callee)] = edge_counts.get((caller, callee), 0) + 1

    compact_paths = []
    for path in result.get("candidate_paths", []):
        compact_path = compact_candidate_path(path)
        nodes = path.get("nodes", [])
        hops = list(zip(nodes, nodes[1:]))
        hop_counts = []
        for caller, callee in hops:
            count = edge_counts.get((caller, callee), 0)
            if not count:
                count = edge_counts.get((callee, caller), 0)
            hop_counts.append(count)
        compact_path["route_exact"] = bool(hops) and all(count == 1 for count in hop_counts)
        compact_path["edge_ambiguity_count"] = sum(count > 1 for count in hop_counts)
        compact_paths.append(compact_path)

    return {
        "schema_version": result.get("schema_version"),
        "analysis_mode": "fast_static",
        "input": result.get("input"),
        "backend": result.get("backend"),
        "native_backend": result.get("native_backend", []),
        "training_sample": result.get("training_sample"),
        "sample_label": result.get("sample_label"),
        "sample_class": result.get("sample_class"),
        "sample_family": result.get("sample_family"),
        "manifest": compact_manifest,
        "graph": compact_graph(result),
        "findings": [compact_finding(item) for item in result.get("findings", [])],
        "candidate_paths": compact_paths,
        "candidate_graph": build_candidate_graph(compact_paths),
        "source_sink_graph": build_source_sink_graph(compact_paths),
        "static_flow": result.get("static_flow", {}),
        "statistics": result.get("statistics", {}),
        "limitations": result.get("limitations", []),
    }


def _compact_record(record, keys):
    if not isinstance(record, dict):
        return record
    return {key: record[key] for key in keys if key in record and record[key] is not None}


def canonical_analysis(result):
    """Build the canonical analysis view without duplicated graph/path data."""
    analysis = strip_instruction_fields(result)
    analysis.pop("unified_graph", None)
    analysis.pop("permissions", None)
    advanced = analysis.get("advanced_static")
    if isinstance(advanced, dict):
        advanced.pop("paths", None)
    return strip_removed_flow_report_fields(analysis)


def _graph_for_result(result):
    if result.get("classification") != "potential_malicious_activity":
        graph = build_call_graph(result.get("functions", []), result.get("edges", []))
        sources = {f["symbol"] for f in result.get("findings", []) if f["kind"] == "source"}
        sinks = {f["symbol"] for f in result.get("findings", []) if f["kind"] == "sink"}
        return graph, sources, sinks

    graph = build_call_graph([], [])
    sources, sinks = set(), set()
    for path in result.get("paths", []):
        nodes = path.get("nodes", []) or path.get("route", {}).get("steps", [])
        source = path.get("source", {}).get("symbol")
        sink = path.get("sink", {}).get("symbol")
        if source:
            sources.add(source)
        if sink:
            sinks.add(sink)
        for node in nodes:
            graph.add_node(node)
        for caller, callee in zip(nodes, nodes[1:]):
            graph.add_edge(caller, callee)
    return graph, sources, sinks

def write_json(result, output_path, compact=False):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=None if compact else 2,
                  separators=(",", ":") if compact else None)

def write_dot(result, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    graph, sources, sinks = _graph_for_result(result)
    # Emit DOT directly. This avoids a graph-framework dependency and keeps
    # Android descriptors safe by using generated identifiers.
    def quote(value):
        return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'

    safe_names = {node: f"node_{index}" for index, node in enumerate(graph.nodes)}
    lines = ["digraph G {"]
    for original, safe in safe_names.items():
        attrs = [f"label={quote(str(original).replace(':', '_'))}"]
        if original in sources:
            attrs.extend(['color="#22c55e"', 'style="filled"', 'fillcolor="#dcfce7"'])
        elif original in sinks:
            attrs.extend(['color="#ef4444"', 'style="filled"', 'fillcolor="#fee2e2"'])
        lines.append(f"  {safe} [{', '.join(attrs)}];")
    for caller, callee in graph.edges():
        lines.append(f"  {safe_names[caller]} -> {safe_names[callee]};")
    lines.append("}")
    Path(output_path).write_text("\n".join(lines) + "\n", encoding="utf-8")

def write_html(result, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        from pyvis.network import Network
    except ImportError as exc:
        raise RuntimeError("HTML export requires pyvis: pip install pyvis") from exc
    graph, sources, sinks = _graph_for_result(result)
    net = Network(height="850px", width="100%", directed=True, bgcolor="#111827", font_color="#f9fafb")
    for node, attrs in graph.nodes.items():
        color = "#22c55e" if node in sources else "#ef4444" if node in sinks else "#64748b"
        details = [str(node)]
        for key in ("file", "source_file", "class_path", "container", "signature"):
            value = attrs.get(key)
            if value and str(value) not in details:
                details.append(f"{key}: {value}")
        net.add_node(node, label=f"{node}\n{attrs.get('class_path') or attrs.get('source_file') or attrs.get('file') or ''}",
                     title="<br>".join(details), color=color)
    for caller, callee, attrs in graph.edges(data=True):
        edge_details = [str(attrs.get("site", ""))]
        for key in ("caller_file", "caller_source_file", "callee_file", "callee_source_file"):
            if attrs.get(key):
                edge_details.append(f"{key}: {attrs[key]}")
        net.add_edge(caller, callee, arrows="to", title="<br>".join(x for x in edge_details if x))
    net.set_options('{"physics":{"enabled":true},"interaction":{"hover":true,"navigationButtons":true,"keyboard":true}}')
    net.write_html(str(output_path), open_browser=False)
