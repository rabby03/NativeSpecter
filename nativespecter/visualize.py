import json
from pathlib import Path
import networkx as nx

def load_result(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def export_graph(result, fmt, output):
    graph = nx.DiGraph()
    for fn in result.get("functions", []):
        graph.add_node(fn["name"])
    for edge in result.get("edges", []):
        graph.add_edge(edge["caller"], edge["callee"])
    if fmt == "dot":
        from networkx.drawing.nx_pydot import write_dot
        write_dot(graph, output)
        return
    if fmt == "html":
        try:
            from pyvis.network import Network
        except ImportError:
            raise RuntimeError("Install HTML dependency: pip install '.[html]'")
        net = Network(height="850px", width="100%", directed=True, bgcolor="#111827", font_color="#f9fafb")
        sources = {x["symbol"] for x in result.get("findings", []) if x["kind"] == "source"}
        sinks = {x["symbol"] for x in result.get("findings", []) if x["kind"] == "sink"}
        for node in graph.nodes:
            color = "#22c55e" if node in sources else "#ef4444" if node in sinks else "#64748b"
            net.add_node(node, label=node, title=node, color=color)
        for u, v in graph.edges:
            net.add_edge(u, v, arrows="to")
        net.set_options('{"physics":{"enabled":true},"interaction":{"hover":true,"navigationButtons":true}}')
        net.write_html(output, open_browser=False)
        return
    raise ValueError("Unsupported graph format: " + fmt)
