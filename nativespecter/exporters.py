import json
import networkx as nx
from pathlib import Path
from .graph import build_call_graph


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
    return analysis


def _graph_for_result(result):
    if result.get("classification") != "potential_malicious_activity":
        graph = build_call_graph(result.get("functions", []), result.get("edges", []))
        sources = {f["symbol"] for f in result.get("findings", []) if f["kind"] == "source"}
        sinks = {f["symbol"] for f in result.get("findings", []) if f["kind"] == "sink"}
        return graph, sources, sinks

    graph = nx.DiGraph()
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
        graph.add_edges_from(zip(nodes, nodes[1:]))
    return graph, sources, sinks

def write_json(result, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)

def write_dot(result, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    graph, sources, sinks = _graph_for_result(result)
    for node in graph:
        if node in sources:
            graph.nodes[node]["color"] = "#22c55e"
            graph.nodes[node]["style"] = "filled"
            graph.nodes[node]["fillcolor"] = "#dcfce7"
        elif node in sinks:
            graph.nodes[node]["color"] = "#ef4444"
            graph.nodes[node]["style"] = "filled"
            graph.nodes[node]["fillcolor"] = "#fee2e2"
    try:
        from networkx.drawing.nx_pydot import write_dot
        # pydot treats ':' as a port separator in unquoted node identifiers;
        # Android descriptors and qualified native symbols commonly contain
        # it.  Use safe DOT identifiers while preserving the original name as
        # a label and in the JSON reports.
        safe_names = {node: f"node_{index}" for index, node in enumerate(graph.nodes())}
        dot_graph = nx.DiGraph()
        for original, safe in safe_names.items():
            attrs = {"label": str(original).replace(":", "_")}
            if original in sources:
                attrs.update(color="#22c55e", style="filled", fillcolor="#dcfce7")
            elif original in sinks:
                attrs.update(color="#ef4444", style="filled", fillcolor="#fee2e2")
            dot_graph.add_node(safe, **attrs)
        for caller, callee in graph.edges():
            dot_graph.add_edge(safe_names[caller], safe_names[callee])
        write_dot(dot_graph, output_path)
    except ImportError as exc:
        raise RuntimeError("DOT export requires pydot and Graphviz: pip install pydot") from exc

def write_html(result, output_path):
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        from pyvis.network import Network
    except ImportError as exc:
        raise RuntimeError("HTML export requires pyvis: pip install pyvis") from exc
    graph, sources, sinks = _graph_for_result(result)
    net = Network(height="850px", width="100%", directed=True, bgcolor="#111827", font_color="#f9fafb")
    for node, attrs in graph.nodes(data=True):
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
