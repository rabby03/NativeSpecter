import networkx as nx

def build_call_graph(functions, edges):
    graph = nx.DiGraph()
    for fn in functions or []:
        graph.add_node(fn.get("name"), **{
            "entry": fn.get("entry"),
            "signature": fn.get("signature"),
            "is_external": fn.get("is_external", False),
        })
    for edge in edges or []:
        caller, callee = edge.get("caller"), edge.get("callee")
        if caller and callee:
            graph.add_edge(caller, callee, site=edge.get("site"), target=edge.get("target"))
    return graph

def candidate_source_sink_paths(graph, findings, cutoff=12, max_paths=500):
    source_nodes = {f["symbol"] for f in findings if f["kind"] == "source" and f["symbol"] in graph}
    sink_nodes = {f["symbol"] for f in findings if f["kind"] == "sink" and f["symbol"] in graph}
    results = []
    for source in sorted(source_nodes):
        for sink in sorted(sink_nodes):
            if source == sink or not nx.has_path(graph, source, sink):
                continue
            for path in nx.all_simple_paths(graph, source, sink, cutoff=cutoff):
                results.append({
                    "nodes": path,
                    "classification": "candidate_call_path",
                    "data_flow_proven": False,
                    "warning": "Call-graph reachability does not prove data propagation."
                })
                if len(results) >= max_paths:
                    return results
    return results
