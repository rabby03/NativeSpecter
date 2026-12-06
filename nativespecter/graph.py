from collections import defaultdict, deque

from .evidence import (classify_sink_boundary, classify_sink_data_flow,
                       classify_source_data)


def _path_endpoint_name(path, endpoint, fallback=None):
    value = path.get(endpoint)
    if isinstance(value, dict):
        return value.get("symbol") or value.get("api") or fallback
    return value or fallback


def build_candidate_graph(paths):
    """Build a shared candidate-path DAG from flattened candidate routes.

    The flattened routes remain useful for compatibility, but this view stores
    each function once and makes shared prefixes/branches explicit.
    """
    nodes = {}
    edges = {}
    roots = set()
    sink_nodes = set()
    for index, path in enumerate(paths or []):
        if not isinstance(path, dict):
            continue
        route = [name for name in path.get("nodes", []) if name]
        if not route:
            continue
        path_id = path.get("path_id", f"path_{index:04d}")
        roots.add(route[0])
        sink = _path_endpoint_name(path, "sink", route[-1])
        sink_nodes.add(sink or route[-1])
        for position, name in enumerate(route):
            record = nodes.setdefault(name, {"id": name, "name": name,
                                              "roles": [], "path_ids": []})
            role = "source" if position == 0 else "sink" if position == len(route) - 1 else "intermediate"
            if role not in record["roles"]:
                record["roles"].append(role)
            if path_id not in record["path_ids"]:
                record["path_ids"].append(path_id)
        for caller, callee in zip(route, route[1:]):
            key = (caller, callee)
            edge = edges.setdefault(key, {"caller": caller, "callee": callee,
                                          "path_ids": []})
            if path_id not in edge["path_ids"]:
                edge["path_ids"].append(path_id)
    node_records = [nodes[name] for name in sorted(nodes)]
    edge_records = [edges[key] for key in sorted(edges)]
    shared_nodes = sum(len(record["path_ids"]) > 1 for record in node_records)
    return {
        "schema_version": "1.0",
        "kind": "candidate_graph",
        "nodes": node_records,
        "edges": edge_records,
        "roots": sorted(roots),
        "sink_nodes": sorted(sink_nodes),
        "statistics": {
            "node_count": len(node_records),
            "edge_count": len(edge_records),
            "source_count": len(roots),
            "sink_count": len(sink_nodes),
            "shared_node_count": shared_nodes,
            "branch_count": sum(1 for node in node_records
                                 if sum(edge["caller"] == node["id"] for edge in edge_records) > 1),
        },
    }


def build_source_sink_graph(paths):
    """Build a source-rooted forest with shared prefixes and sink leaves."""
    candidate = build_candidate_graph(paths)
    grouped = defaultdict(list)
    for index, path in enumerate(paths or []):
        if not isinstance(path, dict) or not path.get("nodes"):
            continue
        route = [name for name in path.get("nodes", []) if name]
        grouped[route[0]].append({
            "path_id": path.get("path_id", f"path_{index:04d}"),
            "route": route,
            "sink": _path_endpoint_name(path, "sink", route[-1]),
        })
    trees = []
    for source in sorted(grouped):
        source_paths = grouped[source]
        subtree = build_candidate_graph([{"path_id": item["path_id"], "nodes": item["route"],
                                          "sink": {"symbol": item["sink"]}}
                                         for item in source_paths])
        subtree["kind"] = "source_sink_tree"
        subtree["source"] = source
        subtree["sink_leaves"] = sorted({item["sink"] for item in source_paths if item["sink"]})
        trees.append(subtree)
    return {
        "schema_version": "1.0",
        "kind": "source_sink_forest",
        "trees": trees,
        "statistics": {
            "tree_count": len(trees),
            "node_count": sum(tree["statistics"]["node_count"] for tree in trees),
            "edge_count": sum(tree["statistics"]["edge_count"] for tree in trees),
            "sink_count": len(candidate.get("sink_nodes", [])),
            "shared_prefix_node_count": sum(tree["statistics"]["shared_node_count"] for tree in trees),
        },
    }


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

class LightweightCallGraph:
    """Small directed call graph backed only by Python adjacency maps."""

    def __init__(self):
        self.nodes = {}
        self.successors = defaultdict(set)
        self.predecessors = defaultdict(set)
        self._edge_data = {}

    def add_node(self, name, **attrs):
        self.nodes.setdefault(name, {}).update(attrs)
        self.successors.setdefault(name, set())
        self.predecessors.setdefault(name, set())

    def add_edge(self, caller, callee, **attrs):
        self.add_node(caller)
        self.add_node(callee)
        self.successors[caller].add(callee)
        self.predecessors[callee].add(caller)
        self._edge_data.setdefault((caller, callee), {}).update(attrs)

    def edges(self, data=False):
        records = []
        for caller, callee in sorted(self._edge_data):
            if data:
                records.append((caller, callee, self._edge_data[(caller, callee)]))
            else:
                records.append((caller, callee))
        return records

    def reverse(self):
        graph = LightweightCallGraph()
        for name, attrs in self.nodes.items():
            graph.add_node(name, **attrs)
        for caller, callee, attrs in self.edges(data=True):
            graph.add_edge(callee, caller, **attrs)
        return graph

    def subgraph(self, selected):
        selected = set(selected)
        graph = LightweightCallGraph()
        for name in sorted(selected):
            if name in self.nodes:
                graph.add_node(name, **self.nodes[name])
        for caller, callee, attrs in self.edges(data=True):
            if caller in selected and callee in selected:
                graph.add_edge(caller, callee, **attrs)
        return graph

    def __contains__(self, name):
        return name in self.nodes

    def __bool__(self):
        return bool(self.nodes)

    def __len__(self):
        return len(self.nodes)


def build_call_graph(functions, edges, lightweight=True):
    """Build the call graph with compact adjacency maps.

    ``lightweight`` remains accepted for caller compatibility; the project no
    longer depends on a graph framework for either fast or full analysis.
    """
    graph = LightweightCallGraph()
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


def _predecessors(graph, node):
    return graph.predecessors.get(node, ())


def _bfs_to_callers(graph, start, cutoff=None):
    """Return a parent map from a callee to every reachable caller.

    Keeping one parent per node has the same shortest-path behavior as storing
    a complete list for every node, but avoids copying and retaining O(V^2)
    path prefixes on large APK call graphs.  The actual route is reconstructed
    only for the winning source/sink pair.
    """
    parents = {start: None}
    depths = {start: 0}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if cutoff is not None and depths[node] >= cutoff:
            continue
        for caller in sorted(_predecessors(graph, node)):
            if caller in parents:
                continue
            parents[caller] = node
            depths[caller] = depths[node] + 1
            queue.append(caller)
    return parents


def _reconstruct_bfs_path(parents, target):
    """Reconstruct start -> target from a caller-BFS parent map."""
    if target not in parents:
        return None
    path = []
    node = target
    while node is not None:
        path.append(node)
        node = parents[node]
    path.reverse()
    return path


def _reachable(adjacency, start):
    reached = {start}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for neighbor in sorted(adjacency.get(node, ())):
            if neighbor not in reached:
                reached.add(neighbor)
                queue.append(neighbor)
    return reached


def _all_simple_paths(adjacency, start, target, cutoff=None):
    """Yield simple paths using an adjacency map and an optional hop limit."""
    path = [start]
    visited = {start}

    def visit(node):
        if node == target:
            yield list(path)
            return
        if cutoff is not None and len(path) - 1 >= cutoff:
            return
        for neighbor in sorted(adjacency.get(node, ())):
            if neighbor in visited:
                continue
            visited.add(neighbor)
            path.append(neighbor)
            yield from visit(neighbor)
            path.pop()
            visited.remove(neighbor)

    yield from visit(start)


def _connected_components(nodes, edges):
    adjacency = defaultdict(set)
    for node in nodes:
        adjacency[node]
    for edge in edges:
        caller, callee = edge["caller"], edge["callee"]
        adjacency[caller].add(callee)
        adjacency[callee].add(caller)
    remaining = set(adjacency)
    count = 0
    while remaining:
        count += 1
        start = next(iter(remaining))
        component = _reachable(adjacency, start)
        remaining.difference_update(component)
    return count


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
        name_text = str(name)
        language = item.get("language", item.get("lang")) or (
            "native" if ":" in name_text and name_text.split(":", 1)[0].lower().endswith(".so")
            else "java" if name_text.startswith("L") else "unknown"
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
            "connected_components": _connected_components(node_records, edge_records.values()),
        },
    }

def candidate_source_sink_paths(graph, findings, cutoff=None, max_paths=None,
                                minimal_only=True, require_data_exit=False,
                                require_data_source=False, require_data_sink=False):
    """Find deterministic candidate routes between matched APIs.

    The default route search is an unbounded shortest-path search.  This is
    intentional: a fixed hop cutoff can hide a real source-to-sink route in a
    large application.  ``cutoff`` remains available as an explicit caller
    override, but analysis modes do not set one by default.

    ``minimal_only`` is kept for API compatibility.  When true (the default),
    the function computes one shortest deterministic route for each
    source/sink pair instead of enumerating an exponential set of simple paths.
    Full and fast NativeSpecter analyses both use this shortest-route mode;
    ``fast`` changes report detail and backend payloads, not route selection.
    ``require_data_exit`` limits sinks to channels classified as leaving the
    app or transmitting data.  It is intentionally separate from
    ``require_data_sink``: local persistence and staging can be suspicious
    even when an external boundary is not proven.
    ``require_data_sink`` keeps sinks that can carry, store, forward, or
    transmit data, while excluding control-only sinks.  Analysis reports use
    this semantic filter and score external-boundary evidence separately.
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
        and (not require_data_sink or classify_sink_data_flow(f)[0])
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
    # For shortest routes, compute each reachable region once.  The previous
    # implementation ran a new shortest-path search for every possible common
    # caller context, which made large APK graphs appear to hang even though
    # the requested result was only one route per source/sink pair.
    # Keep BFS results lazy.  Most callers request a small max_paths value,
    # while the old implementation traversed the complete graph for every
    # source and sink before emitting the first result.
    shortest_from_source = {}
    shortest_from_sink = {}
    source_contexts = {}
    sink_contexts = {}

    def source_routes(source):
        if source not in source_contexts:
            routes = _bfs_to_callers(graph, source, cutoff=cutoff) if minimal_only else None
            shortest_from_source[source] = routes
            source_contexts[source] = (set(routes) if minimal_only else
                                       _reachable(graph.predecessors, source))
        return source_contexts[source]

    def sink_routes(sink):
        if sink not in sink_contexts:
            routes = _bfs_to_callers(graph, sink, cutoff=cutoff) if minimal_only else None
            shortest_from_sink[sink] = routes
            sink_contexts[sink] = (set(routes) if minimal_only else
                                   _reachable(graph.predecessors, sink))
        return sink_contexts[sink]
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
                source_region = source_routes(source)
                sink_region = sink_routes(sink)
                contexts = sorted(source_region & sink_region)
                node_paths = []
                if minimal_only:
                    best_path = None
                    best_key = None
                    for context in contexts:
                        up_path = _reconstruct_bfs_path(
                            shortest_from_source[source], context
                        )
                        sink_to_context = _reconstruct_bfs_path(
                            shortest_from_sink[sink], context
                        )
                        if not up_path or not sink_to_context:
                            continue
                        down_path = list(reversed(sink_to_context))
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
                    # Restrict all-simple-path enumeration to the query's
                    # forward/backward slice. This mode is opt-in; shortest
                    # mode above does not materialize all paths.
                    for context in contexts:
                        for up_path in _all_simple_paths(
                                graph.predecessors, source, context, cutoff=cutoff):
                            remaining = None if cutoff is None else cutoff - (len(up_path) - 1)
                            if remaining is not None and remaining < 0:
                                continue
                            for down_path in _all_simple_paths(
                                    graph.successors, context, sink, cutoff=remaining):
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
        source_record = path.get("source", {})
        sink_record = path.get("sink", {})
        # Overload/signature spellings are implementation variants of the
        # same behavior.  Collapse them to the catalog API identity so they
        # cannot inflate the suspicious-path count.
        source = source_record.get("api") or source_record.get("symbol")
        sink = sink_record.get("api") or sink_record.get("symbol")
        nodes = path.get("nodes", [])
        if not source or not sink or not nodes:
            continue
        key = (source, sink)
        current = shortest.get(key)
        if current is None or (len(nodes), tuple(nodes)) < (
                len(current.get("nodes", [])), tuple(current.get("nodes", []))):
            shortest[key] = path
    result = []
    for index, key in enumerate(sorted(shortest)):
        item = dict(shortest[key])
        item["path_id"] = f"path_{index:04d}_{key[0]}_to_{key[1]}"
        result.append(item)
    return result


def unique_source_sink_paths(paths):
    """Keep one record for each unique source/sink route."""
    unique = []
    seen = set()
    for path in paths or []:
        source_record = path.get("source", {})
        sink_record = path.get("sink", {})
        source = source_record.get("api") or source_record.get("symbol")
        sink = sink_record.get("api") or sink_record.get("symbol")
        nodes = tuple(path.get("nodes", []) or [])
        key = (source, sink, nodes)
        if not source or not sink or not nodes or key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique
