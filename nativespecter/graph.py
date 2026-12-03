import networkx as nx

def build_call_graph(functions, edges):
    graph = nx.DiGraph()
    for fn in functions or []:
        if isinstance(fn, str):
            fn = {"name": fn}
        name = fn.get("name") or fn.get("symbol") or fn.get("api")
        if not name:
            continue
        graph.add_node(name, **{
            "entry": fn.get("entry"),
            "signature": fn.get("signature"),
            "is_external": fn.get("is_external", False),
            "language": fn.get("language", fn.get("lang")),
            "api_type": fn.get("api_type"),
            "api_domain": fn.get("api_domain", fn.get("domain")),
        })
    for edge in edges or []:
        caller = edge.get("caller", edge.get("from"))
        callee = edge.get("callee", edge.get("to"))
        if caller and callee:
            graph.add_edge(caller, callee, site=edge.get("site"), target=edge.get("target"))
    return graph

def candidate_source_sink_paths(graph, findings, cutoff=12, max_paths=500):
    # Do not classify or filter by language here. An API from any catalog
    # family can be a source or sink, and every family can connect to every
    # other family through the supplied unified graph.
    source_nodes = {f["symbol"] for f in findings if f.get("kind") == "source" and f.get("symbol") in graph}
    sink_nodes = {f["symbol"] for f in findings if f.get("kind") == "sink" and f.get("symbol") in graph}
    by_symbol = {}
    for finding in findings:
        by_symbol.setdefault(finding.get("symbol"), []).append(finding)
    results = []
    for source in sorted(source_nodes):
        for sink in sorted(sink_nodes):
            if source == sink:
                node_paths = [[source]]
            else:
                # Call graphs point caller -> callee. A source is commonly a
                # callee, while the method that calls it later calls the sink.
                # Find a common caller context and represent the logical route
                # as source -> context -> sink.
                reverse = graph.reverse(copy=False)
                source_contexts = nx.descendants(reverse, source) | {source}
                sink_contexts = nx.ancestors(graph, sink) | {sink}
                contexts = sorted(source_contexts & sink_contexts)
                node_paths = []
                for context in contexts:
                    for up_path in nx.all_simple_paths(reverse, source, context, cutoff=cutoff):
                        remaining = cutoff - (len(up_path) - 1)
                        if remaining < 0:
                            continue
                        for down_path in nx.all_simple_paths(graph, context, sink, cutoff=remaining):
                            node_paths.append(up_path[:-1] + down_path)
            for path in node_paths:
                source_info = next(f for f in by_symbol[source] if f.get("kind") == "source")
                sink_info = next(f for f in by_symbol[sink] if f.get("kind") == "sink")
                source_domain = source_info.get("api_domain", source_info.get("api_type"))
                sink_domain = sink_info.get("api_domain", sink_info.get("api_type"))
                results.append({
                    "nodes": path,
                    "classification": "candidate_call_path",
                    "source": {
                        "symbol": source,
                        "api": source_info.get("api"),
                        "api_type": source_info.get("api_type"),
                        "api_domain": source_domain,
                        "api_library": source_info.get("api_library", source_info.get("library")),
                    },
                    "sink": {
                        "symbol": sink,
                        "api": sink_info.get("api"),
                        "api_type": sink_info.get("api_type"),
                        "api_domain": sink_domain,
                        "api_library": sink_info.get("api_library", sink_info.get("library")),
                    },
                    "boundary": f"{source_domain}_to_{sink_domain}",
                    "context": path[len(path) // 2] if len(path) > 2 else path[0],
                    "data_flow_proven": False,
                    "warning": "Call-graph reachability does not prove data propagation."
                })
                if len(results) >= max_paths:
                    return results
    return results


def minimal_source_sink_paths(paths):
    """Keep one shortest deterministic route for each source-to-sink pair."""
    shortest = {}
    for path in paths or []:
        source = path.get("source", {}).get("symbol")
        sink = path.get("sink", {}).get("symbol")
        nodes = path.get("nodes", [])
        if not source or not sink or not nodes:
            continue
        key = (source, sink)
        current = shortest.get(key)
        if current is None or (len(nodes), tuple(nodes)) < (len(current.get("nodes", [])), tuple(current.get("nodes", []))):
            shortest[key] = path
    return [shortest[key] for key in sorted(shortest)]
