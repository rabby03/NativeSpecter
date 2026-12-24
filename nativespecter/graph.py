
from collections import Counter, defaultdict, deque
from functools import lru_cache
import json
from pathlib import Path
from urllib.parse import urlparse

from .evidence import (
    classify_sink_boundary,
    classify_sink_data_flow,
    classify_source_data,
)


# ===========================================================================
# Central marker-group catalog
# ===========================================================================

_MARKER_GROUPS_CACHE = None


def _marker_groups_file():
    """Locate data/marker_groups.json."""

    module_dir = Path(__file__).resolve().parent

    candidates = (
        module_dir / "data" / "marker_groups.json",
        module_dir.parent / "data" / "marker_groups.json",
    )

    for candidate in candidates:
        if candidate.is_file():
            return candidate

    raise FileNotFoundError(
        "Could not find data/marker_groups.json. Searched:\n"
        + "\n".join(str(path) for path in candidates)
    )


def load_marker_groups():
    """Load the central marker-group catalog."""

    global _MARKER_GROUPS_CACHE

    if _MARKER_GROUPS_CACHE is not None:
        return _MARKER_GROUPS_CACHE

    marker_file = _marker_groups_file()

    with marker_file.open("r", encoding="utf-8") as handle:
        catalog = json.load(handle)

    if not isinstance(catalog, dict):
        raise ValueError(f"Invalid marker catalog: {marker_file}")

    groups = catalog.get("groups")

    if not isinstance(groups, dict):
        raise ValueError(
            "Marker catalog must contain a top-level 'groups' object: "
            f"{marker_file}"
        )

    validated = {}

    for group_name, group in groups.items():
        if not isinstance(group_name, str):
            continue

        if not isinstance(group, dict):
            continue

        markers = group.get("markers", [])

        if not isinstance(markers, list):
            continue

        validated[group_name] = {
            **group,
            "markers": [
                str(marker).strip().casefold()
                for marker in markers
                if marker is not None and str(marker).strip()
            ],
        }

    _MARKER_GROUPS_CACHE = validated
    return validated


_MARKER_ITEMS_CACHE = None


def _marker_items():
    """Cached (group_name, markers) tuples from the marker catalog."""

    global _MARKER_ITEMS_CACHE

    if _MARKER_ITEMS_CACHE is None:
        _MARKER_ITEMS_CACHE = tuple(
            (group_name, tuple(group.get("markers", [])))
            for group_name, group in load_marker_groups().items()
        )
    return _MARKER_ITEMS_CACHE


def _matching_marker_groups(value):
    """Return catalog groups matching a name or descriptive text."""

    if value is None:
        return []

    normalized = str(value).casefold()

    if not normalized:
        return []

    matches = []

    for group_name, markers in _marker_items():
        for marker in markers:
            if marker in normalized:
                matches.append(group_name)
                break

    return sorted(set(matches))


def _function_marker_groups(item, name, findings=None):
    """Collect marker groups from function metadata and findings."""

    if not isinstance(item, dict):
        item = {}
    if not isinstance(findings, (list, tuple)):
        findings = ()

    # Catalog markers contain no spaces, so omitting empty parts (rather
    # than joining them into runs of spaces) cannot create or destroy a
    # substring match; this avoids building mostly-empty part lists for
    # the common case of bare function records.
    text_parts = []
    if name:
        text_parts.append(str(name))
    for value in (
        item.get("api_type"),
        item.get("api_domain") or item.get("domain"),
        item.get("category"),
        item.get("description"),
        item.get("signature"),
    ):
        if value:
            text_parts.append(str(value))

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        for key in (
            "api",
            "api_type",
            "api_domain",
            "category",
            "behavior_category",
            "description",
            "boundary",
        ):
            if finding.get(key):
                text_parts.append(str(finding[key]))

    matched = _matching_marker_groups(" ".join(text_parts))

    extras = []
    for record in (item, *findings):
        if not isinstance(record, dict):
            continue
        existing = record.get("marker_groups", [])

        if isinstance(existing, (list, tuple, set)):
            extras.extend(str(group) for group in existing if group)

    if not extras:
        return matched
    return sorted(set(matched) | set(extras))


@lru_cache(maxsize=None)
def _is_transformation_group(group_name):
    """Identify transformation groups using catalog metadata."""

    group = load_marker_groups().get(group_name, {})

    searchable = " ".join(
        [
            str(group_name),
            str(group.get("category", "")),
            str(group.get("type", "")),
            str(group.get("role", "")),
            str(group.get("description", "")),
        ]
    ).casefold()

    terms = (
        "transform",
        "encode",
        "encrypt",
        "compress",
        "archive",
        "obfuscat",
        "serialize",
    )

    return any(term in searchable for term in terms)


# ===========================================================================
# General helpers
# ===========================================================================

def _path_endpoint_name(path, endpoint, fallback=None):
    value = path.get(endpoint)

    if isinstance(value, dict):
        return value.get("symbol") or value.get("api") or fallback

    return value or fallback


def _normalise_name(value):
    if value is None:
        return None

    value = str(value).strip()
    return value or None


def _safe_mapping(value):
    return value if isinstance(value, dict) else {}


def _safe_list(value):
    return value if isinstance(value, (list, tuple)) else []


def _infer_language(item, name):
    item = _safe_mapping(item)

    language = item.get("language", item.get("lang"))

    if language:
        return str(language).lower()

    name = str(name)

    if ":" in name:
        prefix = name.split(":", 1)[0].lower()

        if prefix.endswith(".so"):
            return "native"

    if name.startswith("L"):
        return "java"

    return "unknown"


# ===========================================================================
# Candidate graph
# ===========================================================================

def build_candidate_graph(paths):
    """Build a shared DAG from all candidate paths."""

    nodes = {}
    edges = {}
    roots = set()
    sink_nodes = set()
    # Membership sets parallel to the path_ids lists (kept in first-seen
    # order); a plain ``in`` scan of path_ids is O(freq) per occurrence,
    # which turns hub nodes/edges shared by many paths quadratic.
    node_path_seen = {}
    edge_path_seen = {}

    for index, path in enumerate(_safe_list(paths)):
        if not isinstance(path, dict):
            continue

        route = [
            str(name)
            for name in _safe_list(path.get("nodes"))
            if _normalise_name(name)
        ]

        if not route:
            continue

        path_id = str(path.get("path_id") or f"path_{index:06d}")

        roots.add(route[0])

        sink = _path_endpoint_name(path, "sink", route[-1])
        sink = _normalise_name(sink) or route[-1]
        sink_nodes.add(sink)

        for position, name in enumerate(route):
            record = nodes.setdefault(
                name,
                {
                    "id": name,
                    "name": name,
                    "roles": [],
                    "path_ids": [],
                },
            )

            role = (
                "source"
                if position == 0
                else "sink"
                if position == len(route) - 1
                else "intermediate"
            )

            if role not in record["roles"]:
                record["roles"].append(role)

            seen_paths = node_path_seen.setdefault(name, set())
            if path_id not in seen_paths:
                seen_paths.add(path_id)
                record["path_ids"].append(path_id)

        for caller, callee in zip(route, route[1:]):
            key = (caller, callee)

            record = edges.setdefault(
                key,
                {
                    "caller": caller,
                    "callee": callee,
                    "path_ids": [],
                },
            )

            seen_paths = edge_path_seen.setdefault(key, set())
            if path_id not in seen_paths:
                seen_paths.add(path_id)
                record["path_ids"].append(path_id)

    node_records = [nodes[name] for name in sorted(nodes)]
    edge_records = [edges[key] for key in sorted(edges)]

    caller_counts = Counter(
        edge["caller"] for edge in edge_records
    )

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
            "shared_node_count": sum(
                len(node["path_ids"]) > 1
                for node in node_records
            ),
            "branch_count": sum(
                count > 1 for count in caller_counts.values()
            ),
        },
    }


# ===========================================================================
# Function locations
# ===========================================================================

def function_location(
    item,
    fallback_file=None,
    fallback_container=None,
):
    """Return a stable, human-readable function location."""

    item = _safe_mapping(item)

    function = (
        item.get("name")
        or item.get("symbol")
        or item.get("api")
    )

    file_name = (
        item.get("file")
        or item.get("file_name")
        or item.get("source_file")
        or item.get("binary")
        or item.get("input")
        or fallback_file
    )

    container = (
        item.get("container")
        or item.get("module")
        or item.get("library")
        or item.get("binary_name")
        or fallback_container
    )

    if not container and file_name:
        container = str(file_name).rsplit("/", 1)[-1]

    return {
        "function": function,
        "file": str(file_name) if file_name else None,
        "source_file": (
            str(item["source_file"])
            if item.get("source_file")
            else None
        ),
        "class_path": (
            str(item["class_path"])
            if item.get("class_path")
            else None
        ),
        "container": str(container) if container else None,
    }


# ===========================================================================
# Lightweight call graph
# ===========================================================================

class LightweightCallGraph:
    """Directed call graph backed by Python adjacency maps."""

    def __init__(self):
        self.nodes = {}
        self.successors = defaultdict(set)
        self.predecessors = defaultdict(set)
        self._edge_data = {}
        self._sorted_successors = {}

    def add_node(self, name, **attrs):
        name = _normalise_name(name)

        if not name:
            return

        self.nodes.setdefault(name, {}).update(attrs)
        self.successors.setdefault(name, set())
        self.predecessors.setdefault(name, set())

    def add_edge(self, caller, callee, **attrs):
        caller = _normalise_name(caller)
        callee = _normalise_name(callee)

        if not caller or not callee:
            return

        self.add_node(caller)
        self.add_node(callee)

        self.successors[caller].add(callee)
        self.predecessors[callee].add(caller)
        self._sorted_successors.pop(caller, None)

        self._edge_data.setdefault(
            (caller, callee), {}
        ).update(attrs)

    def sorted_successors(self, name):
        name = _normalise_name(name)

        if name not in self._sorted_successors:
            self._sorted_successors[name] = tuple(
                sorted(self.successors.get(name, ()))
            )

        return self._sorted_successors[name]

    def edges(self, data=False):
        records = []

        for caller, callee in sorted(self._edge_data):
            if data:
                records.append((
                    caller,
                    callee,
                    self._edge_data[(caller, callee)],
                ))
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
        selected = {
            str(name)
            for name in selected
            if name is not None
        }

        graph = LightweightCallGraph()

        for name in sorted(selected):
            if name in self.nodes:
                graph.add_node(name, **self.nodes[name])

        for caller, callee, attrs in self.edges(data=True):
            if caller in selected and callee in selected:
                graph.add_edge(caller, callee, **attrs)

        return graph

    def __contains__(self, name):
        return _normalise_name(name) in self.nodes

    def __bool__(self):
        return bool(self.nodes)

    def __len__(self):
        return len(self.nodes)


def _neighbors(adjacency, node):
    if isinstance(adjacency, LightweightCallGraph):
        return adjacency.sorted_successors(node)

    return sorted(adjacency.get(node, ()))


# ===========================================================================
# Call graph construction
# ===========================================================================

def build_call_graph(functions, edges, lightweight=True):
    """Build a directed caller-to-callee call graph."""

    graph = LightweightCallGraph()

    for function in _safe_list(functions):
        if isinstance(function, str):
            function = {"name": function}

        if not isinstance(function, dict):
            continue

        name = _normalise_name(
            function.get("name")
            or function.get("symbol")
            or function.get("api")
        )

        if not name:
            continue

        attrs = {
            "entry": function.get("entry"),
            "signature": function.get("signature"),
            "is_external": function.get("is_external", False),
            "language": function.get(
                "language",
                function.get("lang"),
            ),
            "api_type": function.get("api_type"),
            "api_domain": function.get(
                "api_domain",
                function.get("domain"),
            ),
        }

        attrs.update({
            key: value
            for key, value in function.items()
            if key not in {
                "name", "symbol", "api", "entry", "signature",
                "is_external", "language", "lang", "api_type",
                "api_domain", "domain",
            }
        })

        graph.add_node(name, **attrs)

    for edge in _safe_list(edges):
        if not isinstance(edge, dict):
            continue

        caller = _normalise_name(
            edge.get("caller", edge.get("from"))
        )
        callee = _normalise_name(
            edge.get("callee", edge.get("to"))
        )

        if not caller or not callee:
            continue

        attrs = {
            key: value
            for key, value in edge.items()
            if key not in {"caller", "from", "callee", "to"}
        }

        graph.add_edge(caller, callee, **attrs)

    return graph


# ===========================================================================
# Graph traversal
# ===========================================================================

def _reachable(adjacency, start, cutoff=None):
    """Return nodes reachable from start following adjacency direction."""

    reached = {start}
    depths = {start: 0}
    queue = deque([start])

    while queue:
        node = queue.popleft()

        if cutoff is not None and depths[node] >= cutoff:
            continue

        for neighbor in _neighbors(adjacency, node):
            if neighbor in reached:
                continue

            reached.add(neighbor)
            depths[neighbor] = depths[node] + 1
            queue.append(neighbor)

    return reached


def _all_simple_paths(adjacency, start, target, cutoff=None):
    """Yield simple directed paths."""

    path = [start]
    visited = {start}

    def visit(node):
        if node == target:
            yield list(path)
            return

        if cutoff is not None and len(path) - 1 >= cutoff:
            return

        for neighbor in _neighbors(adjacency, node):
            if neighbor in visited:
                continue

            visited.add(neighbor)
            path.append(neighbor)

            yield from visit(neighbor)

            path.pop()
            visited.remove(neighbor)

    yield from visit(start)


def _shortest_distance(adjacency, start, target, cutoff=None):
    """Find shortest directed distance using BFS."""

    distances = {start: 0}
    queue = deque([start])

    while queue:
        node = queue.popleft()
        distance = distances[node]

        if node == target:
            return distance

        if cutoff is not None and distance >= cutoff:
            continue

        for neighbor in _neighbors(adjacency, node):
            if neighbor in distances:
                continue

            distances[neighbor] = distance + 1
            queue.append(neighbor)

    return None


def _shortest_distances(adjacency, start, cutoff=None):
    """Return shortest directed distances from one start node."""

    distances = {start: 0}
    queue = deque([start])

    while queue:
        node = queue.popleft()
        distance = distances[node]

        if cutoff is not None and distance >= cutoff:
            continue

        for neighbor in _neighbors(adjacency, node):
            if neighbor in distances:
                continue

            distances[neighbor] = distance + 1
            queue.append(neighbor)

    return distances


def _connected_components(nodes, edges):
    """Count weakly connected components."""

    adjacency = defaultdict(set)

    for node in nodes:
        adjacency[node]

    for edge in edges:
        caller = edge["caller"]
        callee = edge["callee"]

        adjacency[caller].add(callee)
        adjacency[callee].add(caller)

    remaining = set(adjacency)
    count = 0

    while remaining:
        count += 1
        # Component identity/order is not exposed; avoid rescanning the
        # remaining node set with min() for every disconnected component.
        start = remaining.pop()
        component = _reachable(adjacency, start)
        remaining.difference_update(component)

    return count


# ===========================================================================
# Unified Java/native semantic graph
# ===========================================================================

def build_unified_graph(
    functions,
    edges,
    fallback_file=None,
    fallback_container=None,
    include_metadata=True,
    compact=False,
):
    """Build the canonical Java/native semantic graph.

    ``include_metadata`` is retained for callers that need the verbose
    derived view.  The analyzer disables it because the complete function and
    edge metadata is already preserved in the canonical top-level fields.
    ``compact`` additionally removes repeated derived location fields.
    """

    node_records = {}

    for function in _safe_list(functions):
        if isinstance(function, str):
            item = {"name": function}
        elif isinstance(function, dict):
            item = function
        else:
            continue

        name = _normalise_name(
            item.get("name")
            or item.get("symbol")
            or item.get("api")
        )

        if not name:
            continue

        language = _infer_language(item, name)

        # Inline equivalent of function_location() restricted to the fields
        # stored below; avoids a throwaway dict allocation per function.
        file_name = (
            item.get("file")
            or item.get("file_name")
            or item.get("source_file")
            or item.get("binary")
            or item.get("input")
            or fallback_file
        )
        container = (
            item.get("container")
            or item.get("module")
            or item.get("library")
            or item.get("binary_name")
            or fallback_container
        )
        if not container and file_name:
            container = str(file_name).rsplit("/", 1)[-1]

        record = {
            "id": name,
            "name": name,
            **({} if compact else {"function": name}),
            "language": language,
            "file": str(file_name) if file_name else None,
            "source_file": (
                str(item["source_file"]) if item.get("source_file") else None
            ),
            "class_path": (
                str(item["class_path"]) if item.get("class_path") else None
            ),
            "container": str(container) if container else None,
            "api_type": item.get("api_type"),
            "api_domain": item.get(
                "api_domain",
                item.get("domain"),
            ),
            **({} if compact else {
                "signature": item.get("signature"),
                "entry": item.get("entry"),
            }),
            "is_external": bool(item.get("is_external", False)),
        }

        if include_metadata:
            record["metadata"] = {
                key: value
                for key, value in item.items()
                if key not in {
                    "name", "symbol", "api", "language", "lang",
                    "api_type", "api_domain", "domain", "signature",
                    "entry", "is_external",
                }
            }

        existing = node_records.get(name)

        if existing:
            existing["is_external"] = (
                existing["is_external"] and record["is_external"]
            )

            for key in (
                "file", "source_file", "class_path", "container",
                "signature", "entry", "api_type", "api_domain",
            ):
                if not existing.get(key):
                    existing[key] = record.get(key)

            if (
                existing["language"] == "unknown"
                and language != "unknown"
            ):
                existing["language"] = language

            if include_metadata:
                existing["metadata"].update(record["metadata"])
        else:
            node_records[name] = record

    edge_records = {}

    # Union-find over endpoints, accumulated while iterating edges, so the
    # connected-component count below needs no second adjacency pass (the
    # old _connected_components rebuilt the full adjacency map and then
    # re-sorted every node's neighbours during BFS).
    parent = {}

    def find(node):
        parent.setdefault(node, node)
        root = node
        while parent[root] != root:
            root = parent[root]
        while parent[node] != root:
            parent[node], node = root, parent[node]
        return root

    for raw in _safe_list(edges):
        if not isinstance(raw, dict):
            continue

        caller = _normalise_name(
            raw.get("caller", raw.get("from"))
        )
        callee = _normalise_name(
            raw.get("callee", raw.get("to"))
        )

        if not caller or not callee:
            continue

        for endpoint in (caller, callee):
            if endpoint not in node_records:
                language = _infer_language({}, endpoint)

                # Inline equivalent of
                # function_location({"name": endpoint}, fallback_file,
                # fallback_container) for the fields stored here.
                missing_container = fallback_container
                if not missing_container and fallback_file:
                    missing_container = str(fallback_file).rsplit("/", 1)[-1]

                node_records[endpoint] = {
                    "id": endpoint,
                    "name": endpoint,
                    "function": endpoint,
                    "language": language,
                    "file": str(fallback_file) if fallback_file else None,
                    "source_file": None,
                    "class_path": None,
                    "container": (
                        str(missing_container) if missing_container else None
                    ),
                    "api_type": None,
                    "api_domain": None,
                    "signature": None,
                    "entry": None,
                    "is_external": True,
                }

                if include_metadata:
                    node_records[endpoint]["metadata"] = {
                        "inferred_from_edge": True,
                    }

        root_caller, root_callee = find(caller), find(callee)
        if root_caller != root_callee:
            parent[root_callee] = root_caller

        edge_kind = raw.get("kind", "call")
        site = raw.get("site", "")
        resolution = raw.get("resolution", "")

        # Tuple key avoids building the edge-id string (and the full record)
        # for edges that turn out to be duplicates.
        key = (caller, callee, edge_kind, site, resolution)

        existing = edge_records.get(key)

        if existing is not None:
            if include_metadata:
                existing["metadata"].update({
                    key2: value
                    for key2, value in raw.items()
                    if key2 not in {
                        "caller", "from", "callee", "to", "kind",
                        "direction", "resolution", "confidence", "site",
                        "parameter_mapping", "object_identity", "value_transfer",
                    }
                })

            if raw.get("confidence") is not None:
                existing["confidence"] = raw.get("confidence")
            continue

        caller_language = node_records[caller]["language"]
        callee_language = node_records[callee]["language"]

        direction = raw.get("direction")

        if not direction and caller_language != callee_language:
            if caller_language == "java" and callee_language == "native":
                direction = "java_to_native"
            elif caller_language == "native" and callee_language == "java":
                direction = "native_to_java"
            else:
                direction = "cross_language"

        edge_id = (
            f"{caller}->{callee}:{edge_kind}:{site}:{resolution}"
        )

        if compact:
            record = {
                "id": edge_id,
                "caller": caller,
                "callee": callee,
                "caller_language": caller_language,
                "callee_language": callee_language,
                "kind": edge_kind,
                "boundary": (
                    caller_language != callee_language
                    or edge_kind == "jni_bridge"
                ),
                "direction": direction,
                "resolution": raw.get("resolution"),
                "confidence": raw.get("confidence"),
            }
        else:
            record = {
                "id": edge_id,
                "caller": caller,
                "callee": callee,
                "caller_function": caller,
                "caller_file": node_records[caller].get("file"),
                "caller_container": node_records[caller].get("container"),
                "callee_function": callee,
                "callee_file": node_records[callee].get("file"),
                "callee_container": node_records[callee].get("container"),
                "caller_language": caller_language,
                "callee_language": callee_language,
                "kind": edge_kind,
                "boundary": (
                    caller_language != callee_language
                    or edge_kind == "jni_bridge"
                ),
                "direction": direction,
                "resolution": raw.get("resolution"),
                "confidence": raw.get("confidence"),
                "parameter_mapping": raw.get("parameter_mapping"),
                "object_identity": raw.get("object_identity", []),
                "value_transfer": raw.get("value_transfer"),
            }

        if include_metadata:
            record["metadata"] = {
                key2: value
                for key2, value in raw.items()
                if key2 not in {
                    "caller", "from", "callee", "to", "kind",
                    "direction", "resolution", "confidence", "site",
                    "parameter_mapping", "object_identity", "value_transfer",
                }
            }

        edge_records[key] = record

    ordered_nodes = [
        node_records[name] for name in sorted(node_records)
    ]

    # Preserve the historical ordering by edge-id string.
    ordered_edges = sorted(edge_records.values(), key=lambda r: r["id"])

    boundary_edges = [
        edge for edge in ordered_edges if edge["boundary"]
    ]

    language_counts = Counter(
        node["language"] for node in ordered_nodes
    )

    kind_counts = Counter(
        edge["kind"] for edge in ordered_edges
    )

    node_index = {
        node["id"]: index
        for index, node in enumerate(ordered_nodes)
    }

    edge_index = {
        edge["id"]: index
        for index, edge in enumerate(ordered_edges)
    }

    return {
        "schema_version": "1.0",
        "kind": "unified_java_native_semantic_graph",
        "nodes": ordered_nodes,
        "edges": ordered_edges,
        "boundary_edges": boundary_edges,
        "node_index": node_index,
        "edge_index": edge_index,
        "statistics": {
            "node_count": len(ordered_nodes),
            "edge_count": len(ordered_edges),
            "boundary_edge_count": len(boundary_edges),
            "language_counts": dict(sorted(language_counts.items())),
            "edge_kind_counts": dict(sorted(kind_counts.items())),
            "connected_components": len({
                find(name) for name in node_records
            }),
        },
    }


# ===========================================================================
# Behavioral subgraph
# ===========================================================================

def build_behavior_subgraph(
    functions,
    edges,
    findings=None,
    components=None,
    paths=None,
    apk_name=None,
):
    """
    Build a heterogeneous behavior graph.

    Permission entities and permission-to-API mapping are intentionally
    excluded. The graph focuses on functions, source/sink evidence,
    transformations, components, and network indicators.
    """

    findings = _safe_list(findings)
    components = _safe_list(components)
    paths = _safe_list(paths)
    functions = _safe_list(functions)
    edges = _safe_list(edges)

    nodes = {}
    edges_out = {}

    def add_node(node_id, entity_type, **attrs):
        if node_id is None:
            return

        node_id = str(node_id)

        if not node_id:
            return

        record = nodes.setdefault(
            node_id,
            {
                "id": node_id,
                "name": node_id,
                "entity_type": entity_type,
            },
        )

        record.update({
            key: value
            for key, value in attrs.items()
            if value is not None
        })

    def add_edge(source, target, relation, **attrs):
        if source is None or target is None:
            return

        source = str(source)
        target = str(target)

        if not source or not target:
            return

        key = (source, target, relation)

        record = edges_out.setdefault(
            key,
            {
                "source": source,
                "target": target,
                "relation": relation,
            },
        )

        record.update({
            key: value
            for key, value in attrs.items()
            if value is not None
        })

    apk_id = f"apk:{apk_name or 'application'}"
    add_node(apk_id, "apk")

    finding_by_symbol = defaultdict(list)

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        symbol = _normalise_name(finding.get("symbol"))

        if symbol:
            finding_by_symbol[symbol].append(finding)

    selected = set()
    function_marker_groups = {}

    # JNI bridge endpoints are graph evidence in their own right. They must
    # survive the marker/finding filter, otherwise a correctly resolved
    # Java->native edge is discarded before candidate-path discovery sees it.
    jni_endpoints = set()
    jni_edges = []
    for edge in edges:
        if not isinstance(edge, dict) or edge.get("kind") != "jni_bridge":
            continue
        jni_edges.append(edge)
        for endpoint in (
            edge.get("caller", edge.get("from")),
            edge.get("callee", edge.get("to")),
        ):
            endpoint = _normalise_name(endpoint)
            if endpoint:
                jni_endpoints.add(endpoint)

    for function in functions:
        if isinstance(function, str):
            item = {}
            name = function
        elif isinstance(function, dict):
            item = function
            name = (
                item.get("name")
                or item.get("symbol")
                or item.get("api")
            )
        else:
            continue

        name = _normalise_name(name)

        if not name:
            continue

        records = finding_by_symbol.get(name, [])

        marker_groups = _function_marker_groups(
            item,
            name,
            records,
        )

        function_marker_groups[name] = marker_groups

        if not records and not marker_groups and name not in jni_endpoints:
            continue

        language = (
            item.get("language", item.get("lang"))
            or _infer_language(item, name)
        )

        language = str(language).lower()

        entity_type = (
            "native_function"
            if language == "native"
            else "java_method"
        )

        if records:
            roles = sorted({
                finding.get("kind")
                for finding in records
                if finding.get("kind")
            })
            category = next(
                (
                    finding.get("category")
                    for finding in records
                    if finding.get("category")
                ),
                None,
            )
        else:
            roles = []
            category = None

        add_node(
            name,
            entity_type,
            language=language,
            roles=roles,
            category=category,
            marker_groups=marker_groups,
            is_external=bool(item.get("is_external", False)),
        )

        selected.add(name)
        add_edge(apk_id, name, "contains")

    # Preserve call relationships between selected functions.
    for raw in edges:
        if not isinstance(raw, dict):
            continue

        caller = _normalise_name(
            raw.get("caller", raw.get("from"))
        )
        callee = _normalise_name(
            raw.get("callee", raw.get("to"))
        )

        if caller in selected and callee in selected:
            add_edge(
                caller,
                callee,
                raw.get("kind") or "calls",
                direction=raw.get("direction"),
                confidence=raw.get("confidence"),
            )

    # Add source, sink and API entities.
    for finding in findings:
        if not isinstance(finding, dict):
            continue

        symbol = _normalise_name(finding.get("symbol"))

        if symbol not in selected:
            continue

        api = finding.get("api")

        if api:
            api_id = f"api:{api}"

            add_node(
                api_id,
                "android_api",
                api=api,
                category=finding.get("category"),
            )

            add_edge(symbol, api_id, "uses_api")

        if finding.get("kind") == "source":
            endpoint_id = f"source_to:{symbol}"

            add_node(
                endpoint_id,
                "source",
                category=finding.get("category"),
                api=api,
            )

            add_edge(endpoint_id, symbol, "source_to")

        elif finding.get("kind") == "sink":
            endpoint_id = f"sink_to:{symbol}"

            add_node(
                endpoint_id,
                "sink",
                category=finding.get("category"),
                api=api,
            )

            add_edge(symbol, endpoint_id, "sink_to")

    # Add component entities.
    for component in components:
        if (
            not isinstance(component, dict)
            or not component.get("name")
        ):
            continue

        component_id = f"component:{component['name']}"

        add_node(
            component_id,
            "component",
            component_type=component.get("type"),
            exported=component.get("exported"),
            protection_level=component.get("permission"),
        )

        add_edge(apk_id, component_id, "declares_component")

    # Add transformation entities from the central marker catalog.
    # A name's transform groups are path-independent; nodes recur across
    # thousands of paths, so resolve each distinct name only once.
    transform_groups_by_name = {}
    for path in paths:
        if not isinstance(path, dict):
            continue

        for name in _safe_list(path.get("nodes")):
            name = _normalise_name(name)

            if name not in selected:
                continue

            transform_groups = transform_groups_by_name.get(name)
            if transform_groups is None:
                groups = set(function_marker_groups.get(name, []))

                if not groups:
                    groups = set(_matching_marker_groups(name))

                transform_groups = sorted(
                    group
                    for group in groups
                    if _is_transformation_group(group)
                )
                transform_groups_by_name[name] = transform_groups

            if transform_groups:
                transform_id = f"transform:{name}"

                add_node(
                    transform_id,
                    "transformation",
                    operation=name,
                    marker_groups=transform_groups,
                )

                add_edge(name, transform_id, "transforms")

        sink = _safe_mapping(path.get("sink"))
        sink_symbol = _normalise_name(sink.get("symbol"))

        evidence = _safe_mapping(path.get("data_flow"))

        for method in _safe_list(evidence.get("method_evidence")):
            if not isinstance(method, dict):
                continue

            for url in _safe_list(method.get("urls")):
                try:
                    domain = urlparse(str(url)).netloc
                except ValueError:
                    continue

                if not domain:
                    continue

                domain_id = f"domain:{domain}"

                add_node(
                    domain_id,
                    "url_domain",
                    url=domain,
                )

                if sink_symbol in selected:
                    add_edge(
                        sink_symbol,
                        domain_id,
                        "communicates_with",
                    )

            for ip_address in _safe_list(method.get("ip_addresses")):
                ip_id = f"ip:{ip_address}"

                add_node(
                    ip_id,
                    "ip_address",
                    address=ip_address,
                )

                if sink_symbol in selected:
                    add_edge(
                        sink_symbol,
                        ip_id,
                        "communicates_with",
                    )

    # Preserve explicit JNI bridge relationships (collected during the
    # endpoint scan above instead of re-filtering every edge).
    for edge in jni_edges:
        caller = _normalise_name(
            edge.get("caller", edge.get("from"))
        )
        callee = _normalise_name(
            edge.get("callee", edge.get("to"))
        )

        if caller in selected and callee in selected:
            add_edge(
                caller,
                callee,
                "jni_bridge",
                confidence=edge.get("confidence"),
            )

    ordered_nodes = sorted(
        nodes.values(),
        key=lambda item: item["id"],
    )

    ordered_edges = sorted(
        edges_out.values(),
        key=lambda item: (
            item["source"],
            item["target"],
            item["relation"],
        ),
    )

    return {
        "schema_version": "1.0",
        "kind": "behavior_heterogeneous_subgraph",
        "nodes": ordered_nodes,
        "edges": ordered_edges,
        "statistics": {
            "node_count": len(ordered_nodes),
            "edge_count": len(ordered_edges),
            "entity_type_counts": dict(sorted(
                Counter(
                    node.get("entity_type")
                    for node in ordered_nodes
                ).items()
            )),
        },
    }


# ===========================================================================
# Candidate source-to-sink paths
# ===========================================================================

def candidate_source_sink_paths(
    graph,
    findings,
    cutoff=None,
    max_paths=None,
    minimal_only=False,
    require_data_exit=False,
    require_data_source=False,
    require_data_sink=False,
    taint_enabled=False,
):
    """
    Discover directed candidate source-to-sink call paths.

    minimal_only=False:
        Retain all simple paths within cutoff/max_paths.

    minimal_only=True:
        Retain all shortest paths for each source/sink pair.

    Call-path reachability does not prove byte-level data flow.
    """

    if max_paths is not None and max_paths <= 0:
        return []

    if cutoff is not None:
        cutoff = int(cutoff)

        if cutoff < 0:
            return []

    if not isinstance(graph, LightweightCallGraph):
        raise TypeError(
            "Expected LightweightCallGraph from build_call_graph()."
        )

    if taint_enabled:
        taint_graph = LightweightCallGraph()
        for name, attrs in graph.nodes.items():
            taint_graph.add_node(name, **attrs)
        for caller, callee, attrs in graph.edges(data=True):
            blocked = (
                attrs.get("taint_blocked") is True
                or attrs.get("barrier") is True
                or attrs.get("taint_allowed") is False
            )
            if attrs.get("kind") == "jni_bridge":
                byte_flow = attrs.get("byte_flow")
                mapping = attrs.get("parameter_mapping") or {}
                mapped_parameters = [
                    parameter for parameter in mapping.get("parameters", [])
                    if parameter.get("role") == "java_parameter"
                ]
                has_return = (mapping.get("return") or {}).get("descriptor") not in {
                    None, "", "V",
                }
                blocked = blocked or (
                    (isinstance(byte_flow, dict)
                     and not byte_flow.get("signature_evidence", bool(mapping)))
                    or (byte_flow is None and not mapping)
                    or not (mapped_parameters or has_return)
                )
            transfer = attrs.get("value_transfer")
            if isinstance(transfer, dict):
                blocked = blocked or (
                    transfer.get("data_flow_supported") is False
                    or transfer.get("taint_reachable") is False
                    or transfer.get("taint_allowed") is False
                )
            elif transfer is False:
                blocked = True
            if not blocked:
                taint_graph.add_edge(caller, callee, **attrs)
        graph = taint_graph

    findings = [
        finding
        for finding in _safe_list(findings)
        if isinstance(finding, dict)
    ]

    source_info = {}
    sink_info = {}

    for finding in findings:
        symbol = _normalise_name(finding.get("symbol"))

        if not symbol or symbol not in graph:
            continue

        if finding.get("kind") == "source":
            if (
                require_data_source
                and not classify_source_data(finding)[0]
            ):
                continue

            source_info.setdefault(symbol, finding)

        elif finding.get("kind") == "sink":
            if (
                require_data_exit
                and not classify_sink_boundary(finding)[0]
            ):
                continue

            if (
                require_data_sink
                and not classify_sink_data_flow(finding)[0]
            ):
                continue

            sink_info.setdefault(symbol, finding)

    source_nodes = sorted(source_info)
    sink_nodes = sorted(sink_info)

    sink_flow = {
        symbol: classify_sink_data_flow(info)
        for symbol, info in sink_info.items()
    }

    results = []
    seen_paths = set()

    for source in source_nodes:
        reachable = _reachable(
            graph,
            source,
            cutoff=cutoff,
        )

        shortest_distances = (
            _shortest_distances(graph, source, cutoff=cutoff)
            if minimal_only
            else None
        )

        for sink in sink_nodes:
            if source == sink or sink not in reachable:
                continue

            if minimal_only:
                shortest_distance = shortest_distances.get(sink)

                if shortest_distance is None:
                    continue

                path_cutoff = shortest_distance
            else:
                path_cutoff = cutoff

            for node_path in _all_simple_paths(
                graph,
                source,
                sink,
                cutoff=path_cutoff,
            ):
                if minimal_only and (
                    len(node_path) - 1 != shortest_distance
                ):
                    continue

                path_key = (
                    source,
                    sink,
                    tuple(node_path),
                )

                if path_key in seen_paths:
                    continue

                seen_paths.add(path_key)

                source_record = source_info[source]
                sink_record = sink_info[sink]

                source_domain = source_record.get(
                    "api_domain",
                    source_record.get("api_type"),
                )

                sink_domain = sink_record.get(
                    "api_domain",
                    sink_record.get("api_type"),
                )

                (
                    flow_supported,
                    flow_confidence,
                    flow_reason,
                ) = sink_flow[sink]

                source_node = graph.nodes.get(source, {})
                sink_node = graph.nodes.get(sink, {})

                results.append({
                    "nodes": node_path,
                    "classification": "candidate_call_path",
                    "source": {
                        "symbol": source,
                        "api": source_record.get("api"),
                        "api_type": source_record.get("api_type"),
                        "api_domain": source_domain,
                        "api_library": source_record.get(
                            "api_library",
                            source_record.get("library"),
                        ),
                        "category": source_record.get("category"),
                        "behavior_category": source_record.get(
                            "behavior_category",
                            source_record.get("category"),
                        ),
                        "threat_family": source_record.get(
                            "threat_family",
                            [],
                        ),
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
                        "api_library": sink_record.get(
                            "api_library",
                            sink_record.get("library"),
                        ),
                        "category": sink_record.get("category"),
                        "behavior_category": sink_record.get(
                            "behavior_category",
                            sink_record.get("category"),
                        ),
                        "threat_family": sink_record.get(
                            "threat_family",
                            [],
                        ),
                        "boundary": sink_record.get("boundary"),
                        "description": sink_record.get("description"),
                        "taint_parameter": sink_record.get(
                            "taint_parameter"
                        ),
                        "function": sink,
                        "file": sink_node.get("file"),
                        "source_file": sink_node.get("source_file"),
                        "class_path": sink_node.get("class_path"),
                        "container": sink_node.get("container"),
                    },
                    "boundary": f"{source_domain}_to_{sink_domain}",
                    "context": (
                        node_path[len(node_path) // 2]
                        if len(node_path) > 2
                        else node_path[0]
                    ),
                    "data_flow_supported": flow_supported,
                    "flow_confidence": flow_confidence,
                    "flow_status": "static_candidate",
                    "evidence_level": (
                        "heuristic" if flow_supported else "limited"
                    ),
                    "evidence_reason": flow_reason,
                    "warning": (
                        "Static candidate based on directed call-path "
                        "reachability and sink semantics. This does not "
                        "establish byte-level data flow."
                    ),
                })

                if max_paths is not None and len(results) >= max_paths:
                    return results

    return results


# ===========================================================================
# Exact duplicate removal
# ===========================================================================

def unique_source_sink_paths(paths):
    """Remove exact duplicate routes only."""

    unique = []
    seen = set()

    for path in _safe_list(paths):
        if not isinstance(path, dict):
            continue

        source_record = _safe_mapping(path.get("source"))
        sink_record = _safe_mapping(path.get("sink"))

        source = (
            source_record.get("symbol")
            or source_record.get("api")
        )

        sink = (
            sink_record.get("symbol")
            or sink_record.get("api")
        )

        nodes = tuple(
            str(node)
            for node in _safe_list(path.get("nodes"))
            if _normalise_name(node)
        )

        if not source or not sink or not nodes:
            continue

        key = (str(source), str(sink), nodes)

        if key in seen:
            continue

        seen.add(key)
        unique.append(dict(path))

    for index, path in enumerate(unique):
        path["path_id"] = f"path_{index:06d}"

    return unique
