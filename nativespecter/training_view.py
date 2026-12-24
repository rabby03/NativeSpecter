"""Compact analysis view persisted for behavior-model training.

The canonical ``analysis.json`` keeps the complete forensic report.  This
module builds the much smaller ``training.json`` view used by the graph/path
encoder, evidence scoring, and supervision.  Only fields that are actually
read while training or evaluating are retained; report-only metadata,
duplicate graph views, and audit-only evidence are dropped.

Graph edges reference their endpoints by node position (``edge_encoding`` =
``"node_index"``) so long method signatures are stored once instead of on
every edge.  The encoder expands this representation transparently and still
accepts legacy string-encoded graphs.
"""

from __future__ import annotations

# Top-level analysis fields consumed by the trainer.
ANALYSIS_FIELDS = frozenset({
    "schema_version",
    "sample_label",
    "path_node_encoding",
    "behavior_subgraph",
    "candidate_graph",
    "source_sink_graph",
    "permissions",
    "components",
    "findings",
    "candidate_paths",
    "detection_paths",
    "taint_enabled",
})

# Path fields read by the encoder, evidence scoring, or path supervision.
PATH_FIELDS = frozenset({
    "path_id",
    "nodes",
    "source",
    "sink",
    "boundary",
    "data_flow",
    "boundary_evidence",
    "sink_semantics",
    "alias_analysis",
    "route_exact",
    "edge_ambiguity_count",
    "path_label",
    "malicious",
    "label",
    "annotation",
    "tainted",
    "taint_status",
})

# Endpoint fields used to identify and score source/sink records.
SOURCE_FIELDS = frozenset({
    "symbol",
    "api",
    "category",
})

SINK_FIELDS = frozenset({
    "symbol",
    "api",
    "category",
    "boundary",
})

# Path evidence read by the encoder, validator, or evidence scorer.
DATA_FLOW_FIELDS = frozenset({
    "data_flow_supported",
    "data_flow_candidate",
    "confidence",
    "sink_argument",
    "sink_arguments",
    "tainted_sink",
    "byte_flow_detected",
    "potential_exfiltration",
    "network_endpoints",
})

BOUNDARY_EVIDENCE_FIELDS = frozenset({
    "channel",
    "data_leaves_app",
    "data_leaves_device",
    "egress_tier",
})

SINK_SEMANTICS_FIELDS = frozenset({
    "id",
    "role",
    "confidence",
    "channel",
})

ALIAS_ANALYSIS_FIELDS = frozenset({
    "jni_boundary_count",
})

# Graph node/edge fields read while building tensor features.
NODE_FIELDS = frozenset({
    "id",
    "name",
    "function",
    "symbol",
    "entity_type",
    "language",
    "lang",
    "api_type",
    "is_external",
    "api_library",
    "library",
    "container",
})

EDGE_FIELDS = frozenset({
    "caller",
    "from",
    "source",
    "source_id",
    "callee",
    "to",
    "target",
    "target_id",
    "kind",
    "direction",
    "resolution",
})

# Finding fields used to derive node roles/category/library features.
FINDING_FIELDS = frozenset({
    "symbol",
    "kind",
    "category",
    "api_library",
    "library",
})

# Tree/candidate statistics consumed by the model.
STATISTIC_FIELDS = (
    "node_count",
    "edge_count",
    "sink_count",
    "branch_count",
    "shared_node_count",
)


def _select(record, fields):
    if not isinstance(record, dict):
        return record

    return {
        key: value
        for key, value in record.items()
        if key in fields
    }


def _node_identity(node):
    """Return the raw key used to reference a node from an edge."""
    if isinstance(node, str):
        return node

    if isinstance(node, dict):
        return (
            node.get("id")
            or node.get("name")
            or node.get("function")
            or node.get("symbol")
        )

    return None


def _edge_endpoints(edge):
    if not isinstance(edge, dict):
        return None, None

    return (
        edge.get("caller")
        or edge.get("from")
        or edge.get("source")
        or edge.get("source_id"),
        edge.get("callee")
        or edge.get("to")
        or edge.get("target")
        or edge.get("target_id"),
    )


def _compact_node(node):
    if not isinstance(node, dict):
        return node

    # Keep the original record if it has none of the recognized identity
    # fields so an unusual node representation is never silently blanked.
    compact = _select(node, NODE_FIELDS) or dict(node)

    # Many graphs repeat the same identifier in ``id``, ``name``, ``function``
    # and ``symbol``.  The encoder reads the first available identity field,
    # so keeping the later duplicates only wastes storage.
    identity = _node_identity(compact)

    if identity is not None:
        duplicates = [
            key
            for key in ("id", "name", "function", "symbol")
            if key in compact and compact[key] == identity
        ]

        for key in duplicates[1:]:
            del compact[key]

    return compact


def _compact_edge(edge):
    if not isinstance(edge, dict):
        return edge

    return _select(edge, EDGE_FIELDS) or dict(edge)


def _compact_edges(edges, nodes):
    """Encode edge endpoints as node indices so names are stored once.

    Strings are kept for edges whose endpoints are not present in the node
    list, so the reader can transparently mix both representations.
    """
    index_by_identity = {}

    if nodes is not None and all(
        isinstance(node, (dict, str)) for node in nodes
    ):
        for position, node in enumerate(nodes):
            identity = _node_identity(node)

            if isinstance(identity, str) and identity not in index_by_identity:
                index_by_identity[identity] = position

    compact_edges = []
    indexed = False

    for edge in edges:
        if isinstance(edge, (list, tuple)):
            # Already in node-index form from a previous compaction.
            compact_edges.append(list(edge))
            indexed = True
            continue

        compact_edge = _compact_edge(edge)

        if index_by_identity:
            source, target = _edge_endpoints(edge)

            if (
                isinstance(source, str)
                and isinstance(target, str)
                and source in index_by_identity
                and target in index_by_identity
            ):
                encoded = [
                    index_by_identity[source],
                    index_by_identity[target],
                ]

                for key in ("kind", "direction", "resolution"):
                    encoded.append(compact_edge.get(key))

                while len(encoded) > 2 and encoded[-1] is None:
                    encoded.pop()

                compact_edges.append(encoded)
                indexed = True
                continue

        compact_edges.append(compact_edge)

    return compact_edges, indexed


def _compact_statistics(statistics):
    if not isinstance(statistics, dict):
        return {}

    return {
        field: statistics[field]
        for field in STATISTIC_FIELDS
        if field in statistics
    }


def _compact_graph(graph, include_statistics=False):
    if not isinstance(graph, dict):
        return graph

    compact = {}
    nodes = None

    if isinstance(graph.get("nodes"), list):
        nodes = [
            _compact_node(node) for node in graph["nodes"]
        ]
        compact["nodes"] = nodes

    if isinstance(graph.get("edges"), list):
        edges, indexed = _compact_edges(graph["edges"], nodes)
        compact["edges"] = edges

        if indexed:
            compact["edge_encoding"] = "node_index"

    if include_statistics:
        statistics = _compact_statistics(graph.get("statistics"))

        if statistics:
            compact["statistics"] = statistics

    return compact


def _compact_behavior_graph(graph, relevant_nodes=None):
    """Keep only behavior nodes represented in training supervision.

    The analyzer's behavior graph can contain the complete application graph.
    Training only consumes graph context that is present in a candidate or
    detection route, or marked by a source/sink finding.  Persisting unrelated
    application nodes makes the cache large without changing model input.
    """
    if not isinstance(graph, dict) or not relevant_nodes:
        return _compact_graph(graph)

    nodes = graph.get("nodes")
    if not isinstance(nodes, list):
        return _compact_graph(graph)

    retained = []
    retained_identities = set()
    for node in nodes:
        identity = _node_identity(node)
        if identity in relevant_nodes:
            retained.append(node)
            retained_identities.add(identity)

    # If the source report uses a different identity representation, keep the
    # original graph rather than silently producing an incomplete graph.
    if not retained:
        return _compact_graph(graph)

    compact_graph = dict(graph)
    compact_graph["nodes"] = retained
    edges = graph.get("edges")
    if isinstance(edges, list):
        filtered_edges = []
        old_to_new = {
            index: new_index
            for new_index, (index, node) in enumerate(
                (item for item in enumerate(nodes)
                 if _node_identity(item[1]) in retained_identities)
            )
        }
        for edge in edges:
            if isinstance(edge, (list, tuple)):
                if len(edge) >= 2:
                    source = old_to_new.get(edge[0])
                    target = old_to_new.get(edge[1])
                    if source is not None and target is not None:
                        filtered_edges.append([
                            source,
                            target,
                            *list(edge[2:]),
                        ])
                continue
            source, target = _edge_endpoints(edge)
            if source in retained_identities and target in retained_identities:
                filtered_edges.append(edge)
        compact_graph["edges"] = filtered_edges

    return _compact_graph(compact_graph)


def _compact_candidate_graph(graph):
    return _compact_graph(graph, include_statistics=True)


def _compact_source_sink_graph(graph):
    if not isinstance(graph, dict):
        return graph

    trees = graph.get("trees")

    if not isinstance(trees, list):
        return {}

    compact_trees = []

    for tree in trees:
        if not isinstance(tree, dict) or not tree.get("source"):
            continue

        compact_tree = {"source": tree["source"]}

        statistics = _compact_statistics(tree.get("statistics"))

        if statistics:
            compact_tree["statistics"] = statistics

        compact_trees.append(compact_tree)

    return {"trees": compact_trees}


def _compact_finding(finding):
    if not isinstance(finding, dict):
        return finding

    return _select(finding, FINDING_FIELDS) or finding


def _compact_mapping(value, fields):
    if not isinstance(value, dict):
        return value

    # Retain the original mapping when none of the model fields are present so
    # evidence-availability checks keep their original meaning.
    return _select(value, fields) or value


def _compact_endpoint(endpoint, fields):
    if not isinstance(endpoint, dict):
        return endpoint

    compact = _select(endpoint, fields) or dict(endpoint)

    # ``function`` is only a fallback for ``symbol``; store it once when the
    # two identifiers are identical.  The same applies to ``id``/``name``.
    identity = compact.get("symbol") or compact.get("function")

    if (
        identity is not None
        and compact.get("function") == identity
        and compact.get("symbol") == identity
    ):
        del compact["function"]

    for key in ("id", "name"):
        if key in compact and compact[key] == identity:
            del compact[key]

    return compact


def _compact_path(path, identity_only=False):
    if not isinstance(path, dict):
        return path

    if identity_only:
        return {
            key: path[key]
            for key in ("path_id", "nodes")
            if key in path
        }

    compact = _select(path, PATH_FIELDS)

    if isinstance(compact.get("source"), dict):
        compact["source"] = _compact_endpoint(
            compact["source"],
            SOURCE_FIELDS,
        )

    if isinstance(compact.get("sink"), dict):
        compact["sink"] = _compact_endpoint(
            compact["sink"],
            SINK_FIELDS,
        )

    for key, fields in (
        ("data_flow", DATA_FLOW_FIELDS),
        ("boundary_evidence", BOUNDARY_EVIDENCE_FIELDS),
        ("sink_semantics", SINK_SEMANTICS_FIELDS),
        ("alias_analysis", ALIAS_ANALYSIS_FIELDS),
    ):
        if key in compact:
            compact[key] = _compact_mapping(compact[key], fields)

    return compact


def _encode_path_nodes(paths, node_index):
    """Replace repeated route symbols with behavior-graph node indexes."""
    if not isinstance(paths, list) or not node_index:
        return paths

    encoded = []
    for path in paths:
        if not isinstance(path, dict):
            encoded.append(path)
            continue

        nodes = path.get("nodes")
        if not isinstance(nodes, list):
            encoded.append(path)
            continue

        indexes = [node_index.get(node) for node in nodes]
        if any(index is None for index in indexes):
            encoded.append(path)
            continue

        compact = dict(path)
        compact["nodes"] = indexes
        encoded.append(compact)

    return encoded


def compact_training_analysis(analysis):
    """Return the minimal analysis view consumed by model training.

    The result keeps the graph, path, manifest, finding, and label inputs the
    encoder and evidence scorer read.  Report-only fields, duplicate graph
    views, raw endpoint catalogs, and unused path evidence are removed.
    """
    if not isinstance(analysis, dict):
        return analysis

    compact = _select(analysis, ANALYSIS_FIELDS)

    relevant_nodes = set()
    if analysis.get("path_node_encoding") != "behavior_index":
        for path_key in ("detection_paths", "candidate_paths"):
            for path in analysis.get(path_key, []) or []:
                if not isinstance(path, dict):
                    continue
                for node in path.get("nodes", []) or []:
                    identity = _node_identity(node)
                    if identity is not None:
                        relevant_nodes.add(identity)

        for finding in analysis.get("findings", []) or []:
            if isinstance(finding, dict):
                identity = finding.get("symbol")
                if identity is not None:
                    relevant_nodes.add(identity)

    for field, compactor in (
        ("behavior_subgraph", lambda value: _compact_behavior_graph(
            value,
            relevant_nodes or {
                _node_identity(node)
                for node in value.get("nodes", [])
                if isinstance(value, dict)
            },
        )),
        ("candidate_graph", _compact_candidate_graph),
        ("source_sink_graph", _compact_source_sink_graph),
    ):
        value = compact.get(field)

        if isinstance(value, dict):
            compact[field] = compactor(value)

    findings = compact.get("findings")

    if isinstance(findings, list):
        compact["findings"] = [
            _compact_finding(finding) for finding in findings
        ]

    detection_paths = compact.get("detection_paths")

    if isinstance(detection_paths, list):
        compact["detection_paths"] = [
            _compact_path(path) for path in detection_paths
        ]

    candidate_paths = compact.get("candidate_paths")

    if isinstance(candidate_paths, list):
        if detection_paths:
            # The encoder merges detection_paths with the remaining
            # candidate_paths and prefers the first (detection) record. Keep
            # only route identity for candidates so full evidence metadata is
            # stored once instead of being duplicated for every overlapping
            # route.
            compact["candidate_paths"] = [
                _compact_path(path, identity_only=True)
                for path in candidate_paths
            ]
        else:
            compact["candidate_paths"] = [
                _compact_path(path) for path in candidate_paths
            ]

    behavior_nodes = compact.get("behavior_subgraph", {}).get("nodes", [])
    node_index = {
        _node_identity(node): index
        for index, node in enumerate(behavior_nodes)
        if _node_identity(node) is not None
    }
    if node_index:
        compact["path_node_encoding"] = "behavior_index"
        compact["detection_paths"] = _encode_path_nodes(
            compact.get("detection_paths"),
            node_index,
        )
        compact["candidate_paths"] = _encode_path_nodes(
            compact.get("candidate_paths"),
            node_index,
        )

    return compact
