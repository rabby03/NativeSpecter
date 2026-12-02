import json
import networkx as nx
from .graph import build_call_graph

def write_json(result, output_path):
    with open(output_path, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)

def write_dot(result, output_path):
    graph = build_call_graph(result.get("functions", []), result.get("edges", []))
    try:
        from networkx.drawing.nx_pydot import write_dot
        write_dot(graph, output_path)
    except ImportError as exc:
        raise RuntimeError("DOT export requires pydot and Graphviz: pip install pydot") from exc

def write_html(result, output_path):
    try:
        from pyvis.network import Network
    except ImportError as exc:
        raise RuntimeError("HTML export requires pyvis: pip install pyvis") from exc
    graph = build_call_graph(result.get("functions", []), result.get("edges", []))
    sources = {f["symbol"] for f in result.get("findings", []) if f["kind"] == "source"}
    sinks = {f["symbol"] for f in result.get("findings", []) if f["kind"] == "sink"}
    net = Network(height="850px", width="100%", directed=True, bgcolor="#111827", font_color="#f9fafb")
    for node, attrs in graph.nodes(data=True):
        color = "#22c55e" if node in sources else "#ef4444" if node in sinks else "#64748b"
        net.add_node(node, label=node, title=attrs.get("signature") or node, color=color)
    for caller, callee, attrs in graph.edges(data=True):
        net.add_edge(caller, callee, arrows="to", title=attrs.get("site", ""))
    net.set_options('{"physics":{"enabled":true},"interaction":{"hover":true,"navigationButtons":true,"keyboard":true}}')
    net.write_html(str(output_path), open_browser=False)
