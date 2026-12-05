import networkx as nx
from .evidence import (classify_sink_boundary, classify_sink_data_flow,
                       classify_source_data)


def function_location(item, fallback_file=None, fallback_container=None):
    """Return a stable, human-readable location for a function record.

    Function producers use several names for this information, so graph
    consumers should not have to understand backend-specific fields.
    """
    item = item or {}
    function = item.get("name") or item.get("symbol") or item.get("api")
    file_name = (item.get("file") or item.get("file_name") or
                 item.get("source_file") or item.get("binary") or
                 item.get("input") or fallback_file)
    container = (item.get("container") or item.get("module") or
                 item.get("library") or item.get("binary_name") or
                 fallback_container)
    if not container and file_name:
        container = str(file_name).rsplit("/", 1)[-1]
    return {
        "function": function,
        "file": str(file_name) if file_name else None,
        "source_file": (str(item["source_file"]) if item.get("source_file") else None),
        "class_path": (str(item["class_path"]) if item.get("class_path") else None),
        "container": str(container) if container else None,
    }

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
            **{key: value for key, value in fn.items()
               if key not in {"name", "symbol", "api", "entry", "signature", "is_external", "language", "lang", "api_type", "api_domain", "domain"}},
        })
    for edge in edges or []:
        caller = edge.get("caller", edge.get("from"))
        callee = edge.get("callee", edge.get("to"))
        if caller and callee:
            graph.add_edge(caller, callee, **{key: value for key, value in edge.items()
                                             if key not in {"caller", "from", "callee", "to"}})
    return graph


def build_unified_graph(functions, edges, fallback_file=None, fallback_container=None):
    """Build the canonical Java/native semantic graph.

    The legacy call graph remains available for compatibility.  This view
    adds stable node records, deduplicated typed edges, language-boundary
    classification, and indexes used by downstream analyses.
    """
    node_records = {}
    for function in functions or []:
        item = {"name": function} if isinstance(function, str) else dict(function)
        name = item.get("name") or item.get("symbol") or item.get("api")
        if not name:
            continue
        language = item.get("language", item.get("lang")) or (
            "native" if str(name).startswith("native:") else "java" if str(name).startswith("L") else "unknown"
        )
        location = function_location(item, fallback_file, fallback_container)
        record = {
            "id": name,
            "name": name,
            "function": name,
            "language": language,
            "file": location.get("file"),
            "source_file": location.get("source_file"),
            "class_path": location.get("class_path"),
            "container": location.get("container"),
            "api_type": item.get("api_type"),
            "api_domain": item.get("api_domain", item.get("domain")),
            "signature": item.get("signature"),
            "entry": item.get("entry"),
            "is_external": bool(item.get("is_external", False)),
            "metadata": {key: value for key, value in item.items()
                         if key not in {"name", "symbol", "api", "language", "lang", "api_type",
                                        "api_domain", "domain", "signature", "entry", "is_external"}},
        }
        existing = node_records.get(name)
        if existing:
            existing["is_external"] = existing["is_external"] and record["is_external"]
            existing["file"] = existing.get("file") or record.get("file")
            existing["source_file"] = existing.get("source_file") or record.get("source_file")
            existing["class_path"] = existing.get("class_path") or record.get("class_path")
            existing["container"] = existing.get("container") or record.get("container")
            existing["metadata"].update(record["metadata"])
        else:
            node_records[name] = record

    edge_records = {}
    for raw in edges or []:
        caller = raw.get("caller", raw.get("from"))
        callee = raw.get("callee", raw.get("to"))
        if not caller or not callee:
            continue
        caller_language = node_records.get(caller, {}).get("language", "unknown")
        callee_language = node_records.get(callee, {}).get("language", "unknown")
        direction = raw.get("direction")
        if not direction and caller_language != callee_language:
            direction = "java_to_native" if caller_language == "java" else "native_to_java" if callee_language == "java" else "cross_language"
        boundary = caller_language != callee_language or raw.get("kind") == "jni_bridge"
        edge_id = f"{caller}->{callee}:{raw.get('kind', 'call')}:{raw.get('site', '')}:{raw.get('resolution', '')}"
        edge_records.setdefault(edge_id, {
            "id": edge_id,
            "caller": caller,
            "callee": callee,
            "caller_function": caller,
            "caller_file": node_records.get(caller, {}).get("file"),
            "caller_container": node_records.get(caller, {}).get("container"),
            "callee_function": callee,
            "callee_file": node_records.get(callee, {}).get("file"),
            "callee_container": node_records.get(callee, {}).get("container"),
            "caller_language": caller_language,
            "callee_language": callee_language,
            "kind": raw.get("kind", "call"),
            "boundary": boundary,
            "direction": direction,
            "resolution": raw.get("resolution"),
            "confidence": raw.get("confidence"),
            "parameter_mapping": raw.get("parameter_mapping"),
            "object_identity": raw.get("object_identity", []),
            "value_transfer": raw.get("value_transfer"),
            "metadata": {key: value for key, value in raw.items()
                         if key not in {"caller", "from", "callee", "to", "kind", "direction",
                                        "resolution", "confidence", "site", "parameter_mapping",
                                        "object_identity", "value_transfer"}},
        })

    graph = nx.DiGraph()
    for node, record in node_records.items():
        graph.add_node(node, **record)
    for edge in edge_records.values():
        graph.add_edge(edge["caller"], edge["callee"], **edge)

    boundary_edges = [edge for edge in edge_records.values() if edge["boundary"]]
    language_counts = {}
    for record in node_records.values():
        language_counts[record["language"]] = language_counts.get(record["language"], 0) + 1
    kind_counts = {}
    for edge in edge_records.values():
        kind_counts[edge["kind"]] = kind_counts.get(edge["kind"], 0) + 1
    return {
        "schema_version": "1.0",
        "kind": "unified_java_native_semantic_graph",
        "nodes": list(node_records.values()),
        "edges": list(edge_records.values()),
        "boundary_edges": boundary_edges,
        "node_index": {name: index for index, name in enumerate(node_records)},
        "edge_index": {edge["id"]: index for index, edge in enumerate(edge_records.values())},
        "statistics": {
            "node_count": len(node_records),
            "edge_count": len(edge_records),
            "boundary_edge_count": len(boundary_edges),
            "language_counts": language_counts,
            "edge_kind_counts": kind_counts,
            "connected_components": nx.number_weakly_connected_components(graph) if graph else 0,
        },
    }

def candidate_source_sink_paths(graph, findings, cutoff=12, max_paths=500,
                                minimal_only=False, require_data_exit=False,
                                require_data_source=False):
    """Enumerate bounded unique simple candidate routes between matched APIs.

    ``cutoff`` and ``max_paths`` keep path search bounded by default.  Pass
    ``None`` explicitly when an offline consumer truly needs exhaustive
    enumeration.
    ``minimal_only`` is the bounded fast-mode variant.  It computes one
    shortest deterministic route for each source/sink pair instead of
    enumerating an exponential set of simple paths that callers later reduce.
    ``require_data_exit`` limits sinks to channels classified as leaving the
    app or transmitting data.  It is used by analysis reports; callers that
    need all reachable source/sink relationships can leave it disabled.
    ``require_data_source`` removes catalog matches that are only entry
    points, control signals, or generic memory-copy helpers.  The complete
    source findings remain available to report consumers.
    """
    if max_paths is not None and max_paths <= 0:
        return []
    # Do not classify or filter by language here. An API from any catalog
    # family can be a source or sink, and every family can connect to every
    # other family through the supplied unified graph.
    source_nodes = {
        f["symbol"] for f in findings
        if f.get("kind") == "source" and f.get("symbol") in graph
        and (not require_data_source or classify_source_data(f)[0])
    }
    sink_nodes = {
        f["symbol"] for f in findings
        if f.get("kind") == "sink" and f.get("symbol") in graph
        and (not require_data_exit or classify_sink_boundary(f)[0])
    }
    by_symbol = {}
    for finding in findings:
        by_symbol.setdefault(finding.get("symbol"), []).append(finding)
    source_info = {
        symbol: next(f for f in by_symbol[symbol] if f.get("kind") == "source")
        for symbol in source_nodes
    }
    sink_info = {
        symbol: next(f for f in by_symbol[symbol] if f.get("kind") == "sink")
        for symbol in sink_nodes
    }
    sink_flow = {
        symbol: classify_sink_data_flow(info) for symbol, info in sink_info.items()
    }
    reverse = graph.reverse(copy=False)
    source_contexts = {
        source: nx.descendants(reverse, source) | {source} for source in source_nodes
    }
    sink_contexts = {
        sink: nx.ancestors(graph, sink) | {sink} for sink in sink_nodes
    }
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
                source_region = source_contexts[source]
                sink_region = sink_contexts[sink]
                contexts = sorted(source_region & sink_region)
                # Restrict each enumeration to the query's forward/backward
                # slice.  This is a sparse value-flow style optimization: the
                # global graph remains unchanged, but unrelated components
                # cannot participate in all-simple-path exploration.
                reverse_slice = reverse.subgraph(source_region)
                forward_slice = graph.subgraph(sink_region)
                node_paths = []
                if minimal_only:
                    best_path = None
                    best_key = None
                    for context in contexts:
                        try:
                            up_path = nx.shortest_path(reverse_slice, source, context)
                            down_path = nx.shortest_path(forward_slice, context, sink)
                        except nx.NetworkXNoPath:
                            continue
                        candidate = up_path[:-1] + down_path
                        if cutoff is not None and len(candidate) - 1 > cutoff:
                            continue
                        key = (len(candidate), tuple(str(node) for node in candidate))
                        if best_key is None or key < best_key:
                            best_key = key
                            best_path = candidate
                    if best_path:
                        node_paths.append(best_path)
                else:
                    for context in contexts:
                        for up_path in nx.all_simple_paths(reverse_slice, source, context, cutoff=cutoff):
                            remaining = None if cutoff is None else cutoff - (len(up_path) - 1)
                            if remaining is not None and remaining < 0:
                                continue
                            for down_path in nx.all_simple_paths(forward_slice, context, sink, cutoff=remaining):
                                node_paths.append(up_path[:-1] + down_path)
            seen_paths = set()
            for path in node_paths:
                path_key = (source, sink, tuple(path))
                if path_key in seen_paths:
                    continue
                seen_paths.add(path_key)
                source_record = source_info[source]
                sink_record = sink_info[sink]
                source_domain = source_record.get("api_domain", source_record.get("api_type"))
                sink_domain = sink_record.get("api_domain", sink_record.get("api_type"))
                flow_supported, flow_confidence, flow_reason = sink_flow[sink]
                source_node = graph.nodes.get(source, {})
                sink_node = graph.nodes.get(sink, {})
                results.append({
                    "nodes": path,
                    "classification": "candidate_call_path",
                    "source": {
                        "symbol": source,
                        "api": source_record.get("api"),
                        "api_type": source_record.get("api_type"),
                        "api_domain": source_domain,
                        "api_library": source_record.get("api_library", source_record.get("library")),
                        "category": source_record.get("category"),
                        "boundary": source_record.get("boundary"),
                        "description": source_record.get("description"),
                        "function": source,
                        "file": source_node.get("file"),
                        "source_file": source_node.get("source_file"),
                        "class_path": source_node.get("class_path"),
                        "container": source_node.get("container"),
                    },
                    "sink": {
                        "symbol": sink,
                        "api": sink_record.get("api"),
                        "api_type": sink_record.get("api_type"),
                        "api_domain": sink_domain,
                        "api_library": sink_record.get("api_library", sink_record.get("library")),
                        "category": sink_record.get("category"),
                        "boundary": sink_record.get("boundary"),
                        "description": sink_record.get("description"),
                        "taint_parameter": sink_record.get("taint_parameter"),
                        "function": sink,
                        "file": sink_node.get("file"),
                        "source_file": sink_node.get("source_file"),
                        "class_path": sink_node.get("class_path"),
                        "container": sink_node.get("container"),
                    },
                    "boundary": f"{source_domain}_to_{sink_domain}",
                    "context": path[len(path) // 2] if len(path) > 2 else path[0],
                    "data_flow_supported": flow_supported,
                    "flow_status": "static_candidate",
                    "evidence_level": "heuristic" if flow_supported else "limited",
                    "evidence_reason": flow_reason,
                    "warning": "Static candidate based on call-path reachability and sink semantics."
                })
                if max_paths is not None and len(results) >= max_paths:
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


def unique_source_sink_paths(paths):
    """Keep one record for each unique source/sink route."""
    unique = []
    seen = set()
    for path in paths or []:
        source = path.get("source", {}).get("symbol")
        sink = path.get("sink", {}).get("symbol")
        nodes = tuple(path.get("nodes", []) or [])
        key = (source, sink, nodes)
        if not source or not sink or not nodes or key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique
