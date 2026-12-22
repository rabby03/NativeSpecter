
"""Optional graph/path malware models for NativeSpecter analysis reports.

The static analyzer is the sole source of truth for graph construction and
candidate-path discovery. This module consumes persisted analysis.json data.

Model branches:
    1. Persisted behavior graph.
    2. Persisted candidate source-to-sink graph.
    3. Manifest permissions and component metadata.
    4. Candidate/detection paths.

No graph construction or reconstruction is performed in this module.
Static evidence validation remains independent during prediction.

PyTorch is optional. Importing this module does not require it.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path

from .evidence import (
    classify_sink_boundary,
    classify_sink_device_egress,
    score_path_evidence,
    sink_semantics,
    validate_candidate_path,
)

try:
    import torch
    from torch import nn
    from torch.nn import functional as F
except ImportError:  # pragma: no cover
    torch = None
    F = None

    class _MissingModule:
        def __init__(self, *args, **kwargs):
            raise RuntimeError(
                "The graph/path model requires PyTorch. Install it with "
                "pip install -e '.[ml]'"
            )

    class _MissingNN:
        Module = _MissingModule

        def __getattr__(self, _name):
            return _MissingModule

    nn = _MissingNN()


# ===========================================================================
# Feature schema
# ===========================================================================

NODE_CATEGORICAL_FIELDS = (
    "node_kind",
    "language",
    "api_type",
    "category",
    "library",
)

EDGE_CATEGORICAL_FIELDS = (
    "kind",
    "direction",
    "resolution",
)

PATH_CATEGORICAL_FIELDS = (
    "boundary",
    "channel",
    "confidence",
    "source_category",
    "sink_category",
)

NODE_NUMERIC_FIELDS = (
    "is_source",
    "is_sink",
    "is_external",
    "in_degree",
    "out_degree",
)

PATH_NUMERIC_FIELDS = (
    "length",
    "java_nodes",
    "native_nodes",
    "jni_boundaries",
    "data_leaves_device",
    "data_flow_candidate",
    "potential_exfiltration",
    "route_exact",
    "edge_ambiguity_count",
    "source_tree_nodes",
    "source_tree_edges",
    "source_tree_sinks",
    "source_tree_branches",
    "source_tree_shared_nodes",
)

TREE_NUMERIC_FIELDS = (
    "node_count",
    "edge_count",
    "sink_count",
    "branch_count",
    "shared_node_count",
)

PERMISSION_FIELDS = ("permission",)

COMPONENT_CATEGORICAL_FIELDS = (
    "component_type",
    "component_exported",
    "component_enabled",
    "component_permission",
    "component_intent_filters",
)

# Bump when the persisted graph-to-tensor mapping changes.  This is deliberately
# independent of model weights: encoded graph inputs are reusable across epochs
# and checkpoints, while learned embeddings are not.
GRAPH_ENCODING_SCHEMA_VERSION = "graph-encoding-v1"


# ===========================================================================
# General helpers
# ===========================================================================

def _require_torch():
    if torch is None:
        raise RuntimeError(
            "The graph/path model requires PyTorch. Install it with "
            "pip install -e '.[ml]'"
        )


def _text(value):
    return str(value or "")


def _number(value, default=0.0):
    if isinstance(value, bool):
        return float(value)

    if isinstance(value, (int, float)):
        return float(value)

    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _count_feature(value):
    return math.log1p(max(0.0, _number(value)))


def _binary_label(value):
    if isinstance(value, bool):
        return float(value)

    if isinstance(value, (int, float)) and value in (0, 1):
        return float(value)

    value = _text(value).strip().lower()

    if value in {"malicious", "malware", "true", "1", "positive"}:
        return 1.0

    if value in {"benign", "clean", "false", "0", "negative"}:
        return 0.0

    return None


def _sample_label(analysis):
    for key in ("apk_label", "sample_label", "label"):
        if key in analysis:
            label = _binary_label(analysis.get(key))
            if label is not None:
                return label

    training = analysis.get("training", {})

    if isinstance(training, dict):
        return _binary_label(training.get("sample_label"))

    return None


def _path_label(path):
    for key in ("path_label", "malicious", "label"):
        if key in path:
            label = _binary_label(path.get(key))
            if label is not None:
                return label

    annotation = path.get("annotation", {})

    if isinstance(annotation, dict):
        for key in ("path_label", "malicious", "label"):
            if key in annotation:
                label = _binary_label(annotation.get(key))
                if label is not None:
                    return label

    return None


def _training_symbol(value):
    """Normalize native library-qualified symbols for feature matching."""
    if isinstance(value, dict):
        value = (
            value.get("id")
            or value.get("name")
            or value.get("function")
            or value.get("symbol")
        )

    value = str(value or "")

    if ":" in value:
        library, function = value.split(":", 1)

        if library.lower().endswith(".so") and function:
            return function

    return value


def _node_name(node):
    if isinstance(node, str):
        return _training_symbol(node)

    if isinstance(node, dict):
        return _training_symbol(
            node.get("id")
            or node.get("name")
            or node.get("function")
            or node.get("symbol")
        )

    return None


def _node_language(name, node):
    language = (
        node.get("language") or node.get("lang")
        if isinstance(node, dict)
        else None
    )

    if language:
        return _text(language).lower()

    name = _text(name)

    if ":" in name and name.split(":", 1)[0].lower().endswith(".so"):
        return "native"

    if name.startswith("L") and "->" in name:
        return "java"

    return "unknown"


def _as_record(item):
    """Make persisted graph nodes safe to consume as dictionaries."""
    if isinstance(item, dict):
        return dict(item)

    if isinstance(item, str):
        return {"name": item}

    return None


def _records(items):
    return [
        record
        for item in (items or [])
        if (record := _as_record(item)) is not None
    ]


# ===========================================================================
# Manifest feature extraction
# ===========================================================================

def _permission_names(analysis):
    """Normalize permission declarations into permission-name strings."""
    permissions = analysis.get("permissions") or []
    result = []

    def add(value):
        if isinstance(value, str):
            if value:
                result.append(value)

        elif isinstance(value, dict):
            name = (
                value.get("name")
                or value.get("permission")
                or value.get("value")
            )

            if name:
                result.append(_text(name))

    if isinstance(permissions, list):
        for item in permissions:
            add(item)

    elif isinstance(permissions, dict):
        nested = (
            permissions.get("uses_permissions")
            or permissions.get("usesPermissions")
            or permissions.get("declared")
            or permissions.get("permissions")
        )

        if isinstance(nested, list):
            for item in nested:
                add(item)

        elif isinstance(nested, dict):
            for name, enabled in nested.items():
                if enabled:
                    result.append(_text(name))

        else:
            for name, enabled in permissions.items():
                if isinstance(enabled, (bool, int)):
                    if enabled:
                        result.append(_text(name))

                elif isinstance(enabled, dict):
                    add(enabled)

                elif isinstance(enabled, list):
                    for item in enabled:
                        add(item)

    return sorted(set(item for item in result if item))


def _component_records(analysis):
    """Normalize component metadata without retaining component identities."""
    components = analysis.get("components") or []
    result = []

    def add(item, component_type=None):
        if isinstance(item, str):
            result.append({
                "name": item,
                "type": component_type or "unknown",
            })
            return

        if not isinstance(item, dict):
            return

        record = dict(item)

        if component_type and not record.get("type"):
            record["type"] = component_type

        result.append(record)

    if isinstance(components, list):
        for item in components:
            add(item)

    elif isinstance(components, dict):
        if any(
            key in components
            for key in ("name", "type", "class", "class_name")
        ):
            add(components)

        else:
            for component_type, values in components.items():
                if isinstance(values, list):
                    for item in values:
                        add(item, component_type)

                elif isinstance(values, dict):
                    add(values, component_type)

    return result


def _component_values(component):
    component_type = (
        component.get("type")
        or component.get("component_type")
        or component.get("kind")
        or "unknown"
    )

    exported = component.get("exported")
    enabled = component.get("enabled")

    permission = (
        component.get("permission")
        or component.get("required_permission")
        or "none"
    )

    intent_filters = (
        component.get("intent_filters")
        or component.get("intentFilters")
        or []
    )

    return {
        "component_type": _text(component_type).lower(),
        "component_exported": (
            str(bool(exported)).lower()
            if exported is not None
            else "unknown"
        ),
        "component_enabled": (
            str(bool(enabled)).lower()
            if enabled is not None
            else "unknown"
        ),
        "component_permission": _text(permission).lower(),
        "component_intent_filters": str(bool(intent_filters)).lower(),
    }


# ===========================================================================
# Persisted graph access
# ===========================================================================

def _indexed_node_identity(node):
    """Return the raw key used to reference a persisted node."""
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


def _expand_indexed_edges(graph):
    """Return graph edges as dictionaries, expanding node-index encoding.

    Training caches store edge endpoints as node positions to avoid repeating
    long method signatures on every edge.  Older caches keep string endpoints,
    so both forms are accepted and mixed safely.
    """
    edges = graph.get("edges") if isinstance(graph, dict) else None

    if not isinstance(edges, list):
        return []

    if graph.get("edge_encoding") != "node_index":
        return _records(edges)

    nodes = _records(graph.get("nodes"))
    expanded = []

    for item in edges:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            source_index, target_index = item[0], item[1]

            if not (
                isinstance(source_index, int)
                and isinstance(target_index, int)
                and 0 <= source_index < len(nodes)
                and 0 <= target_index < len(nodes)
            ):
                continue

            source = _indexed_node_identity(nodes[source_index])
            target = _indexed_node_identity(nodes[target_index])

            if source is None or target is None:
                continue

            edge = {"caller": source, "callee": target}

            for position, key in enumerate(
                ("kind", "direction", "resolution"),
                start=2,
            ):
                if position < len(item) and item[position] is not None:
                    edge[key] = item[position]

            expanded.append(edge)
            continue

        record = _as_record(item)

        if record is not None:
            expanded.append(record)

    return expanded


def _analysis_graph_parts(analysis):
    """Read a persisted behavior graph. Never construct or reconstruct one."""
    behavior = analysis.get("behavior_subgraph")

    if isinstance(behavior, dict) and behavior.get("nodes") is not None:
        return (
            _records(behavior.get("nodes")),
            _expand_indexed_edges(behavior),
            "behavior_heterogeneous_subgraph",
        )

    unified = analysis.get("unified_graph")

    if isinstance(unified, dict) and unified.get("nodes") is not None:
        return (
            _records(unified.get("nodes")),
            _expand_indexed_edges(unified),
            "full_unified_graph",
        )

    compact_graph = analysis.get("graph")

    if isinstance(compact_graph, dict) and compact_graph.get("nodes") is not None:
        if compact_graph.get("encoding") == "indexed_v1":
            node_vocab = compact_graph.get("node_vocab", {})
            node_fields = compact_graph.get("node_fields", [])
            nodes = []

            for row in compact_graph.get("nodes", []):
                if not isinstance(row, list) or not row:
                    continue

                node = {"name": row[0]}

                for index, field in enumerate(node_fields[1:], start=1):
                    value = row[index] if index < len(row) else 0

                    if field == "is_external":
                        node[field] = bool(value)
                    else:
                        values = node_vocab.get(field, ["unknown"])
                        node[field] = (
                            values[value]
                            if isinstance(value, int)
                            and 0 <= value < len(values)
                            else "unknown"
                        )

                nodes.append(node)

            edge_vocab = compact_graph.get("edge_vocab", {})
            edge_fields = compact_graph.get("edge_fields", [])
            edges = []

            for row in compact_graph.get("edges", []):
                if not isinstance(row, list) or len(row) < 2:
                    continue

                source_index, target_index = row[0], row[1]

                if not (
                    isinstance(source_index, int)
                    and isinstance(target_index, int)
                    and 0 <= source_index < len(nodes)
                    and 0 <= target_index < len(nodes)
                ):
                    continue

                edge = {
                    "caller": nodes[source_index]["name"],
                    "callee": nodes[target_index]["name"],
                }

                for index, field in enumerate(edge_fields[2:], start=2):
                    values = edge_vocab.get(field, ["unknown"])
                    value = row[index] if index < len(row) else 0

                    edge[field] = (
                        values[value]
                        if isinstance(value, int)
                        and 0 <= value < len(values)
                        else "unknown"
                    )

                edges.append(edge)

            return nodes, edges, "compact_indexed_graph"

        return (
            _records(compact_graph.get("nodes")),
            _expand_indexed_edges(compact_graph),
            "compact_unified_graph",
        )

    # Do not build a graph from functions, edges, findings, or candidate paths.
    return [], [], "analysis_incomplete"


def _analysis_tree_parts(analysis):
    """Read persisted candidate/source-sink graph data only."""
    candidate = analysis.get("candidate_graph")
    source_sink = analysis.get("source_sink_graph")

    if not isinstance(candidate, dict):
        candidate = {}

    if not isinstance(source_sink, dict):
        source_sink = {}

    stats = candidate.get("statistics", {}) or {}

    values = [
        _count_feature(stats.get("node_count")),
        _count_feature(stats.get("edge_count")),
        _count_feature(stats.get("sink_count")),
        _count_feature(stats.get("branch_count")),
        _count_feature(stats.get("shared_node_count")),
    ]

    tree_by_source = {}

    trees = source_sink.get("trees", []) or []

    if isinstance(trees, list):
        for tree in trees:
            if not isinstance(tree, dict):
                continue

            source = tree.get("source")

            if not source:
                continue

            tree_by_source[_training_symbol(source)] = (
                tree.get("statistics", {}) or {}
            )

    candidate_view = dict(candidate)
    candidate_view["edges"] = _expand_indexed_edges(candidate)

    return candidate_view, source_sink, values, tree_by_source


def _candidate_graph_parts(analysis):
    """Read candidate graph records persisted by the analyzer."""
    candidate = analysis.get("candidate_graph")

    if not isinstance(candidate, dict):
        candidate = {}

    return (
        _records(candidate.get("nodes")),
        _expand_indexed_edges(candidate),
        candidate,
    )


def _candidate_node_name(node):
    return _node_name(node)


def _candidate_edge_endpoints(edge):
    source = (
        edge.get("caller")
        or edge.get("from")
        or edge.get("source")
        or edge.get("source_id")
    )

    target = (
        edge.get("callee")
        or edge.get("to")
        or edge.get("target")
        or edge.get("target_id")
    )

    return source, target


def _path_identity(path):
    """Return a stable identity used to de-duplicate overlapping path lists."""
    if not isinstance(path, dict):
        return None

    nodes = path.get("nodes")

    if isinstance(nodes, (list, tuple)) and nodes:
        return tuple(_training_symbol(node) for node in nodes)

    path_id = path.get("path_id")

    if path_id is not None:
        return ("path_id", str(path_id))

    return None


def _model_paths(analysis):
    """Return detection routes followed by the remaining candidate routes.

    ``detection_paths`` is the high-confidence subset and carries the complete
    evidence metadata consumed by the path encoder.  ``candidate_paths`` is the
    broader reachable-route set.  The two lists overlap, so routes are merged
    and de-duplicated while keeping the first (detection) record.  This gives
    the learned path scorer both views instead of silently dropping the
    detection metadata whenever candidate routes exist.
    """
    combined = []
    seen = set()

    path_node_names = None
    if analysis.get("path_node_encoding") == "behavior_index":
        behavior = analysis.get("behavior_subgraph", {})
        nodes = behavior.get("nodes", []) if isinstance(behavior, dict) else []
        path_node_names = [_node_name(node) for node in nodes]

    for path in (
        list(analysis.get("detection_paths") or [])
        + list(analysis.get("candidate_paths") or [])
    ):
        if not isinstance(path, dict):
            continue

        if path_node_names is not None:
            path = dict(path)
            path["nodes"] = [
                path_node_names[node]
                if isinstance(node, int)
                and 0 <= node < len(path_node_names)
                and path_node_names[node] is not None
                else node
                for node in path.get("nodes", []) or []
            ]

        identity = _path_identity(path)

        if identity is not None:
            if identity in seen:
                continue

            seen.add(identity)

        combined.append(path)

    return combined


# ===========================================================================
# Finding metadata
# ===========================================================================

def _finding_roles(analysis):
    roles = defaultdict(set)
    findings_by_symbol = defaultdict(list)

    for finding in analysis.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue

        symbol = _training_symbol(finding.get("symbol"))

        if not symbol:
            continue

        kind = finding.get("kind")

        if kind in {"source", "sink"}:
            roles[symbol].add(kind)

        findings_by_symbol[symbol].append(finding)

    return roles, findings_by_symbol


def _category_for_node(name, findings_by_symbol):
    for item in findings_by_symbol.get(name, []):
        if item.get("category"):
            return item["category"]

    return "unknown"


def _library_for_node(name, findings_by_symbol, node):
    if isinstance(node, dict):
        for key in ("api_library", "library", "container"):
            if node.get(key):
                return node[key]

    for item in findings_by_symbol.get(name, []):
        for key in ("api_library", "library"):
            if item.get(key):
                return item[key]

    return "unknown"


# ===========================================================================
# Feature encoder
# ===========================================================================

class AnalysisFeatureEncoder:
    """Fit categorical vocabularies and encode persisted analysis JSON."""

    def __init__(self, vocabularies=None):
        self.vocabularies = vocabularies or {}
        self._encoded_cache = {}
        self._cache_hits = 0
        self._cache_misses = 0

        fields = (
            NODE_CATEGORICAL_FIELDS
            + EDGE_CATEGORICAL_FIELDS
            + PATH_CATEGORICAL_FIELDS
            + PERMISSION_FIELDS
            + COMPONENT_CATEGORICAL_FIELDS
        )

        for field in fields:
            self.vocabularies.setdefault(field, {"<unk>": 0})

    def _add(self, field, value):
        value = _text(value) or "unknown"
        values = self.vocabularies[field]

        if value not in values:
            values[value] = len(values)

    def _id(self, field, value):
        value = _text(value) or "unknown"
        return self.vocabularies[field].get(value, 0)

    def fit(self, analyses):
        # Fitting can add categorical IDs, so no tensor bundle encoded with the
        # previous vocabulary is valid after this point.
        self.clear_cache()
        for analysis in analyses:
            nodes, edges, _quality = _analysis_graph_parts(analysis)
            candidate_nodes, candidate_edges, _ = (
                _candidate_graph_parts(analysis)
            )

            _roles, findings_by_symbol = _finding_roles(analysis)

            for node in nodes:
                name = _node_name(node) or "unknown"

                self._add(
                    "node_kind",
                    node.get("entity_type")
                    or ("external" if node.get("is_external") else "function"),
                )
                self._add("language", _node_language(name, node))
                self._add("api_type", node.get("api_type") or "unknown")
                self._add(
                    "category",
                    _category_for_node(name, findings_by_symbol),
                )
                self._add(
                    "library",
                    _library_for_node(name, findings_by_symbol, node),
                )

            for edge in edges:
                self._add("kind", edge.get("kind") or "call")
                self._add("direction", edge.get("direction") or "unknown")
                self._add("resolution", edge.get("resolution") or "unknown")

            for node in candidate_nodes:
                name = _candidate_node_name(node) or "unknown"

                self._add(
                    "node_kind",
                    node.get("entity_type")
                    or node.get("kind")
                    or "function",
                )
                self._add("language", _node_language(name, node))
                self._add("api_type", node.get("api_type") or "unknown")
                self._add(
                    "category",
                    _category_for_node(name, findings_by_symbol),
                )
                self._add(
                    "library",
                    _library_for_node(name, findings_by_symbol, node),
                )

            for edge in candidate_edges:
                self._add("kind", edge.get("kind") or "candidate_route")
                self._add("direction", edge.get("direction") or "unknown")
                self._add("resolution", edge.get("resolution") or "unknown")

            for permission in _permission_names(analysis):
                self._add("permission", permission)

            for component in _component_records(analysis):
                values = _component_values(component)

                for field in COMPONENT_CATEGORICAL_FIELDS:
                    self._add(field, values[field])

            for path in _model_paths(analysis):
                if not isinstance(path, dict):
                    continue

                flow = path.get("data_flow", {}) or {}
                boundary = path.get("boundary_evidence", {}) or {}
                source = path.get("source", {}) or {}
                sink = path.get("sink", {}) or {}

                values = {
                    "boundary": path.get("boundary"),
                    "channel": boundary.get("channel"),
                    "confidence": flow.get("confidence"),
                    "source_category": source.get("category"),
                    "sink_category": (
                        (sink_semantics(sink) or {}).get("id")
                        or sink.get("category")
                    ),
                }

                for field, value in values.items():
                    self._add(field, value)

        return self

    def clear_cache(self):
        """Drop reusable encoded graph bundles.

        Analysis dictionaries are treated as immutable after encoding.  A
        caller that edits persisted graph fields can call this method before
        encoding again; the schema version also prevents accidental reuse by a
        future incompatible encoder implementation.
        """
        self._encoded_cache.clear()

    def cache_info(self):
        """Return lightweight counters useful for profiling graph reuse."""
        return {
            "schema_version": GRAPH_ENCODING_SCHEMA_VERSION,
            "entries": len(self._encoded_cache),
            "hits": self._cache_hits,
            "misses": self._cache_misses,
        }

    def encode_cached(self, analysis):
        """Encode one immutable analysis once and reuse its graph bundle.

        The cache owns a strong reference to the analysis object through the
        key value.  This avoids content hashing or repeated JSON parsing while
        ensuring Python object IDs cannot be reused for a different analysis.
        ``clear_cache()`` is the invalidation hook for in-place edits.
        """
        key = (GRAPH_ENCODING_SCHEMA_VERSION, id(analysis))
        cached = self._encoded_cache.get(key)
        if cached is not None and cached[0] is analysis:
            self._cache_hits += 1
            return cached[1]

        encoded = self.encode(analysis)
        self._encoded_cache[key] = (analysis, encoded)
        self._cache_misses += 1
        return encoded

    def to_dict(self):
        return {"vocabularies": self.vocabularies}

    @classmethod
    def from_dict(cls, value):
        return cls((value or {}).get("vocabularies", {}))

    def sizes(self):
        return {
            field: len(values)
            for field, values in self.vocabularies.items()
        }

    def encode(self, analysis):
        _require_torch()

        nodes, edges, quality = _analysis_graph_parts(analysis)

        candidate_graph, source_sink_graph, tree_values, tree_by_source = (
            _analysis_tree_parts(analysis)
        )

        candidate_nodes, candidate_edges, _ = (
            _candidate_graph_parts(analysis)
        )

        permissions = _permission_names(analysis)
        components = _component_records(analysis)

        roles, findings_by_symbol = _finding_roles(analysis)

        # -------------------------------------------------------------------
        # Shared node inventory.
        # -------------------------------------------------------------------

        node_names = []
        node_display_names = []
        node_records = []
        seen = set()

        def add_node(name, display_name, record):
            if not name or name in seen:
                return

            seen.add(name)
            node_names.append(name)
            node_display_names.append(str(display_name or name))
            node_records.append(record)

        for node in nodes:
            name = _node_name(node)

            raw_name = (
                node.get("id")
                or node.get("name")
                or node.get("function")
                or node.get("symbol")
            )

            add_node(name, raw_name, node)

        for edge in edges:
            for key in (
                "caller", "from", "callee", "to", "source", "target",
            ):
                raw = edge.get(key)
                name = _training_symbol(raw)

                if name and name not in seen:
                    add_node(name, raw, {"name": name})

        for node in candidate_nodes:
            name = _candidate_node_name(node)

            raw_name = (
                node.get("id")
                or node.get("name")
                or node.get("function")
                or node.get("symbol")
            )

            add_node(name, raw_name, node)

        if not node_names:
            node_names = ["<empty_graph>"]
            node_display_names = ["<empty_graph>"]
            node_records = [{"name": "<empty_graph>"}]

        node_index = {
            name: index
            for index, name in enumerate(node_names)
        }

        # -------------------------------------------------------------------
        # Candidate graph identity mapping.
        # -------------------------------------------------------------------

        candidate_aliases = {}

        for index, node in enumerate(candidate_nodes):
            name = _candidate_node_name(node)

            if not name:
                continue

            aliases = (
                (
                    node.get("id"),
                    node.get("name"),
                    node.get("function"),
                    node.get("symbol"),
                )
                if isinstance(node, dict)
                else (node,)
            )

            for alias in aliases:
                if alias is None:
                    continue

                candidate_aliases[str(alias)] = name

                normalized = _training_symbol(alias)

                if normalized:
                    candidate_aliases[str(normalized)] = name

            candidate_aliases[str(index)] = name

        candidate_node_indices = sorted({
            node_index[name]
            for name in (
                _candidate_node_name(node)
                for node in candidate_nodes
            )
            if name in node_index
        })

        # -------------------------------------------------------------------
        # Behavior graph edges and degree features.
        # -------------------------------------------------------------------

        indegree = defaultdict(int)
        outdegree = defaultdict(int)
        normalized_edges = []

        for edge in edges:
            caller = _training_symbol(
                edge.get(
                    "caller",
                    edge.get("from", edge.get("source")),
                )
            )

            callee = _training_symbol(
                edge.get(
                    "callee",
                    edge.get("to", edge.get("target")),
                )
            )

            if caller not in node_index or callee not in node_index:
                continue

            indegree[callee] += 1
            outdegree[caller] += 1
            normalized_edges.append((caller, callee, edge))

        # -------------------------------------------------------------------
        # Node features.
        # -------------------------------------------------------------------

        node_categorical = []
        node_numeric = []

        for name, node in zip(node_names, node_records):
            role = roles.get(name, set())

            node_categorical.append([
                self._id(
                    "node_kind",
                    node.get("entity_type")
                    or ("external" if node.get("is_external") else "function"),
                ),
                self._id("language", _node_language(name, node)),
                self._id("api_type", node.get("api_type") or "unknown"),
                self._id(
                    "category",
                    _category_for_node(name, findings_by_symbol),
                ),
                self._id(
                    "library",
                    _library_for_node(name, findings_by_symbol, node),
                ),
            ])

            node_numeric.append([
                float("source" in role),
                float("sink" in role),
                float(bool(node.get("is_external", False))),
                _count_feature(indegree[name]),
                _count_feature(outdegree[name]),
            ])

        # -------------------------------------------------------------------
        # Behavior graph edge features.
        # -------------------------------------------------------------------

        edge_index = []
        edge_categorical = []

        for caller, callee, edge in normalized_edges:
            edge_index.append([
                node_index[caller],
                node_index[callee],
            ])

            edge_categorical.append([
                self._id("kind", edge.get("kind") or "call"),
                self._id("direction", edge.get("direction") or "unknown"),
                self._id("resolution", edge.get("resolution") or "unknown"),
            ])

        # -------------------------------------------------------------------
        # Candidate graph edge features.
        # -------------------------------------------------------------------

        candidate_edge_index = []
        candidate_edge_categorical = []

        for edge in candidate_edges:
            source, target = _candidate_edge_endpoints(edge)

            source_name = candidate_aliases.get(str(source))
            target_name = candidate_aliases.get(str(target))

            if source_name is None:
                source_name = _training_symbol(source)

            if target_name is None:
                target_name = _training_symbol(target)

            if (
                source_name not in node_index
                or target_name not in node_index
            ):
                continue

            candidate_edge_index.append([
                node_index[source_name],
                node_index[target_name],
            ])

            candidate_edge_categorical.append([
                self._id("kind", edge.get("kind") or "candidate_route"),
                self._id("direction", edge.get("direction") or "unknown"),
                self._id("resolution", edge.get("resolution") or "unknown"),
            ])

        # -------------------------------------------------------------------
        # Permission features.
        # -------------------------------------------------------------------

        permission_ids = [
            self._id("permission", permission)
            for permission in permissions
        ]

        # -------------------------------------------------------------------
        # Component features.
        # -------------------------------------------------------------------

        component_categorical = []

        for component in components:
            values = _component_values(component)

            component_categorical.append([
                self._id(field, values[field])
                for field in COMPONENT_CATEGORICAL_FIELDS
            ])

        # -------------------------------------------------------------------
        # Candidate path features.
        # -------------------------------------------------------------------

        path_records = []
        path_node_indices = []
        path_categorical = []
        path_numeric = []
        path_labels = []

        for path in _model_paths(analysis):
            if not isinstance(path, dict):
                continue

            route = [
                name
                for name in (
                    _training_symbol(node)
                    for node in path.get("nodes", [])
                )
                if name in node_index
            ]

            if not route:
                continue

            flow = path.get("data_flow", {}) or {}
            boundary = path.get("boundary_evidence", {}) or {}
            source = path.get("source", {}) or {}
            sink = path.get("sink", {}) or {}

            source_name = (
                _training_symbol(source.get("symbol"))
                or _training_symbol(source.get("api"))
                or route[0]
            )

            source_tree = tree_by_source.get(source_name, {})
            sink_semantic = sink_semantics(sink) or {}

            inferred_leaves, _inferred_channel = (
                classify_sink_device_egress(sink)
            )

            if boundary.get("data_leaves_device") is not None:
                inferred_leaves = boundary.get("data_leaves_device")

            inferred_exfiltration = (
                flow.get("data_flow_supported") is True
                and inferred_leaves is True
            )

            languages = [
                _node_language(name, node_records[node_index[name]])
                for name in route
            ]

            path_node_indices.append([
                node_index[name]
                for name in route
            ])

            path_categorical.append([
                self._id("boundary", path.get("boundary")),
                self._id("channel", boundary.get("channel")),
                self._id("confidence", flow.get("confidence")),
                self._id("source_category", source.get("category")),
                self._id(
                    "sink_category",
                    sink_semantic.get("id") or sink.get("category"),
                ),
            ])

            path_numeric.append([
                _count_feature(max(0, len(route) - 1)),
                float(sum(language == "java" for language in languages)),
                float(sum(language == "native" for language in languages)),
                _number(
                    (path.get("alias_analysis", {}) or {}).get(
                        "jni_boundary_count"
                    )
                ),
                _number(boundary.get("data_leaves_device"), -1.0),
                _number(
                    flow.get(
                        "data_flow_candidate",
                        flow.get("data_flow_supported"),
                    )
                ),
                _number(inferred_exfiltration),
                _number(path.get("route_exact")),
                _number(path.get("edge_ambiguity_count")),
                _count_feature(source_tree.get("node_count")),
                _count_feature(source_tree.get("edge_count")),
                _count_feature(source_tree.get("sink_count")),
                _count_feature(source_tree.get("branch_count")),
                _count_feature(source_tree.get("shared_node_count")),
            ])

            path_records.append(path)
            path_labels.append(_path_label(path))

        # -------------------------------------------------------------------
        # Return encoded report.
        # -------------------------------------------------------------------

        return {
            "node_names": node_names,
            "node_display_names": node_display_names,

            "node_categorical": torch.tensor(
                node_categorical,
                dtype=torch.long,
            ),
            "node_numeric": torch.tensor(
                node_numeric,
                dtype=torch.float32,
            ),

            "edge_index": (
                torch.tensor(edge_index, dtype=torch.long).t().contiguous()
                if edge_index
                else torch.empty((2, 0), dtype=torch.long)
            ),
            "edge_categorical": (
                torch.tensor(edge_categorical, dtype=torch.long)
                if edge_categorical
                else torch.empty(
                    (0, len(EDGE_CATEGORICAL_FIELDS)),
                    dtype=torch.long,
                )
            ),

            "candidate_node_indices": torch.tensor(
                candidate_node_indices,
                dtype=torch.long,
            ),
            "candidate_edge_index": (
                torch.tensor(
                    candidate_edge_index,
                    dtype=torch.long,
                ).t().contiguous()
                if candidate_edge_index
                else torch.empty((2, 0), dtype=torch.long)
            ),
            "candidate_edge_categorical": (
                torch.tensor(
                    candidate_edge_categorical,
                    dtype=torch.long,
                )
                if candidate_edge_categorical
                else torch.empty(
                    (0, len(EDGE_CATEGORICAL_FIELDS)),
                    dtype=torch.long,
                )
            ),

            "permission_ids": torch.tensor(
                permission_ids,
                dtype=torch.long,
            ),
            "component_categorical": (
                torch.tensor(
                    component_categorical,
                    dtype=torch.long,
                )
                if component_categorical
                else torch.empty(
                    (0, len(COMPONENT_CATEGORICAL_FIELDS)),
                    dtype=torch.long,
                )
            ),

            "path_node_indices": [
                torch.tensor(item, dtype=torch.long)
                for item in path_node_indices
            ],
            "path_categorical": (
                torch.tensor(path_categorical, dtype=torch.long)
                if path_categorical
                else torch.empty(
                    (0, len(PATH_CATEGORICAL_FIELDS)),
                    dtype=torch.long,
                )
            ),
            "path_numeric": (
                torch.tensor(path_numeric, dtype=torch.float32)
                if path_numeric
                else torch.empty(
                    (0, len(PATH_NUMERIC_FIELDS)),
                    dtype=torch.float32,
                )
            ),

            "path_records": path_records,
            "graph_label": _sample_label(analysis),
            "path_labels": path_labels,
            "graph_quality": quality,
            "candidate_graph": candidate_graph,
            "source_sink_graph": source_sink_graph,
            "tree_numeric": torch.tensor(
                tree_values,
                dtype=torch.float32,
            ),
            "analysis_input": analysis.get("input"),
        }


# ===========================================================================
# Typed graph message passing
# ===========================================================================

class _TypedGraphLayer(nn.Module):
    """Directional typed message-passing layer."""

    def __init__(self, hidden_size, edge_size):
        super().__init__()

        self.self_projection = nn.Linear(hidden_size, hidden_size)
        self.in_projection = nn.Linear(
            hidden_size + edge_size,
            hidden_size,
        )
        self.out_projection = nn.Linear(
            hidden_size + edge_size,
            hidden_size,
        )
        self.update = nn.Linear(hidden_size * 3, hidden_size)
        self.norm = nn.LayerNorm(hidden_size)

    def forward(self, hidden, edge_index, edge_hidden):
        message_size = hidden.size(1) + edge_hidden.size(1)
        device = hidden.device

        incoming = hidden.new_zeros((hidden.size(0), message_size))
        outgoing = hidden.new_zeros((hidden.size(0), message_size))

        incoming_count = hidden.new_zeros((hidden.size(0), 1))
        outgoing_count = hidden.new_zeros((hidden.size(0), 1))

        if edge_index.numel():
            source, target = edge_index[0], edge_index[1]

            incoming.index_add_(
                0,
                target,
                torch.cat([hidden[source], edge_hidden], dim=-1),
            )

            outgoing.index_add_(
                0,
                source,
                torch.cat([hidden[target], edge_hidden], dim=-1),
            )

            ones = hidden.new_ones((source.numel(), 1))

            incoming_count.index_add_(0, target, ones)
            outgoing_count.index_add_(0, source, ones)

        incoming = self.in_projection(
            incoming / incoming_count.clamp_min(1.0)
        )

        outgoing = self.out_projection(
            outgoing / outgoing_count.clamp_min(1.0)
        )

        updated = self.update(
            torch.cat(
                [
                    self.self_projection(hidden),
                    incoming,
                    outgoing,
                ],
                dim=-1,
            )
        )

        return self.norm(hidden + F.gelu(updated))


# ===========================================================================
# Graph/path classifier
# ===========================================================================

class GraphPathClassifier(nn.Module):
    """Four-branch APK classifier and candidate-path scorer."""

    def __init__(
        self,
        encoder,
        hidden_size=128,
        graph_layers=3,
        max_path_length=256,
    ):
        _require_torch()
        super().__init__()

        self.encoder_sizes = encoder.sizes()
        self.hidden_size = hidden_size
        self.graph_layers = graph_layers
        self.max_path_length = max_path_length

        categorical_size = 24
        self.categorical_size = categorical_size

        self.node_embeddings = nn.ModuleList([
            nn.Embedding(self.encoder_sizes[field], categorical_size)
            for field in NODE_CATEGORICAL_FIELDS
        ])

        self.edge_embeddings = nn.ModuleList([
            nn.Embedding(self.encoder_sizes[field], categorical_size)
            for field in EDGE_CATEGORICAL_FIELDS
        ])

        self.node_input = nn.Linear(
            categorical_size * len(NODE_CATEGORICAL_FIELDS)
            + len(NODE_NUMERIC_FIELDS),
            hidden_size,
        )

        self.edge_input = nn.Linear(
            categorical_size * len(EDGE_CATEGORICAL_FIELDS),
            hidden_size,
        )

        # Shared message-passing weights; the two graph topologies are
        # processed independently.
        self.layers = nn.ModuleList([
            _TypedGraphLayer(hidden_size, hidden_size)
            for _ in range(graph_layers)
        ])

        self.graph_attention = nn.Linear(hidden_size, 1)
        self.candidate_attention = nn.Linear(hidden_size, 1)

        self.tree_projection = nn.Linear(
            len(TREE_NUMERIC_FIELDS),
            hidden_size,
        )

        self.graph_head = nn.Sequential(
            nn.Linear(hidden_size, hidden_size),
            nn.GELU(),
            nn.Linear(hidden_size, 1),
        )

        # Permission branch.
        self.permission_embedding = nn.Embedding(
            self.encoder_sizes["permission"],
            hidden_size,
        )

        # Component branch.
        self.component_embeddings = nn.ModuleList([
            nn.Embedding(self.encoder_sizes[field], categorical_size)
            for field in COMPONENT_CATEGORICAL_FIELDS
        ])

        self.component_projection = nn.Linear(
            categorical_size * len(COMPONENT_CATEGORICAL_FIELDS),
            hidden_size,
        )

        self.manifest_projection = nn.Linear(
            hidden_size * 2,
            hidden_size,
        )

        # Candidate path branch.
        self.path_embeddings = nn.ModuleList([
            nn.Embedding(self.encoder_sizes[field], categorical_size)
            for field in PATH_CATEGORICAL_FIELDS
        ])

        self.position_embedding = nn.Embedding(
            max_path_length,
            hidden_size,
        )

        transformer_layer = nn.TransformerEncoderLayer(
            d_model=hidden_size,
            nhead=4,
            dim_feedforward=hidden_size * 2,
            dropout=0.1,
            batch_first=True,
            activation="gelu",
        )

        self.path_transformer = nn.TransformerEncoder(
            transformer_layer,
            num_layers=2,
        )

        self.path_metadata = nn.Linear(
            categorical_size * len(PATH_CATEGORICAL_FIELDS)
            + len(PATH_NUMERIC_FIELDS),
            hidden_size,
        )

        # mean + max + first + last = 4H; metadata = H.
        self.path_projection = nn.Linear(
            hidden_size * 5,
            hidden_size,
        )

        self.path_head = nn.Sequential(
            nn.Linear(hidden_size, hidden_size),
            nn.GELU(),
            nn.Linear(hidden_size, 1),
        )

        self.path_attention = nn.Linear(hidden_size, 1)

        # Four representation branches plus path-presence indicator.
        self.fusion_head = nn.Sequential(
            nn.Linear(hidden_size * 4 + 1, hidden_size),
            nn.GELU(),
            nn.Linear(hidden_size, 1),
        )

    def _categorical_embedding(self, values, embeddings):
        if values.numel() == 0:
            return values.new_zeros(
                (
                    *values.shape[:-1],
                    len(embeddings) * self.categorical_size,
                ),
                dtype=torch.float32,
            )

        return torch.cat(
            [
                embedding(values[..., index])
                for index, embedding in enumerate(embeddings)
            ],
            dim=-1,
        )

    def _path_representations(self, hidden, encoded):
        path_vectors = []

        for route in encoded["path_node_indices"]:
            route = route.to(hidden.device)

            if route.numel() == 0:
                continue

            route_hidden = hidden.index_select(0, route)

            length = min(
                route_hidden.size(0),
                self.max_path_length,
            )

            route_hidden = (
                route_hidden[:length]
                + self.position_embedding(
                    torch.arange(length, device=hidden.device)
                )
            )

            transformed = self.path_transformer(
                route_hidden.unsqueeze(0)
            ).squeeze(0)

            mean = transformed.mean(dim=0)
            maximum = transformed.max(dim=0).values

            endpoints = torch.cat(
                [transformed[0], transformed[-1]],
                dim=-1,
            )

            path_vectors.append(
                torch.cat([mean, maximum, endpoints], dim=-1)
            )

        if not path_vectors:
            return (
                hidden.new_empty((0, self.hidden_size)),
                hidden.new_empty((0,)),
            )

        route_vectors = torch.stack(path_vectors)

        metadata = self._categorical_embedding(
            encoded["path_categorical"].to(hidden.device),
            self.path_embeddings,
        )

        metadata = torch.cat(
            [
                metadata,
                encoded["path_numeric"].to(hidden.device),
            ],
            dim=-1,
        )

        metadata = self.path_metadata(metadata)

        route_vectors = self.path_projection(
            torch.cat([route_vectors, metadata], dim=-1)
        )

        return (
            route_vectors,
            self.path_head(route_vectors).squeeze(-1),
        )

    def _candidate_graph_representation(self, initial_hidden, encoded):
        """Message-pass over the persisted candidate graph topology."""
        device = initial_hidden.device

        candidate_indices = encoded[
            "candidate_node_indices"
        ].to(device)

        if candidate_indices.numel() == 0:
            return initial_hidden.new_zeros(self.hidden_size)

        candidate_hidden = initial_hidden

        candidate_edge_index = encoded[
            "candidate_edge_index"
        ].to(device)

        candidate_edge_categorical = encoded[
            "candidate_edge_categorical"
        ].to(device)

        candidate_edge_hidden = self.edge_input(
            self._categorical_embedding(
                candidate_edge_categorical,
                self.edge_embeddings,
            )
        )

        for layer in self.layers:
            candidate_hidden = layer(
                candidate_hidden,
                candidate_edge_index,
                candidate_edge_hidden,
            )

        selected = candidate_hidden.index_select(
            0,
            candidate_indices,
        )

        scores = self.candidate_attention(selected).squeeze(-1)
        weights = torch.softmax(scores, dim=0)

        return (weights.unsqueeze(-1) * selected).sum(dim=0)

    def _manifest_representation(self, encoded, device):
        permission_ids = encoded["permission_ids"].to(device)
        component_values = encoded["component_categorical"].to(device)

        if permission_ids.numel():
            permission_vectors = self.permission_embedding(permission_ids)
            permission_embedding = permission_vectors.mean(dim=0)
        else:
            permission_embedding = (
                self.permission_embedding.weight.new_zeros(
                    self.hidden_size
                )
            )

        if component_values.numel():
            component_vectors = self._categorical_embedding(
                component_values,
                self.component_embeddings,
            )

            component_vectors = self.component_projection(component_vectors)
            component_embedding = component_vectors.mean(dim=0)
        else:
            component_embedding = permission_embedding.new_zeros(
                self.hidden_size
            )

        return self.manifest_projection(
            torch.cat(
                [permission_embedding, component_embedding],
                dim=-1,
            )
        )

    def forward(self, encoded):
        device = next(self.parameters()).device

        node_categorical = encoded["node_categorical"].to(device)
        node_numeric = encoded["node_numeric"].to(device)

        initial_hidden = self.node_input(
            torch.cat(
                [
                    self._categorical_embedding(
                        node_categorical,
                        self.node_embeddings,
                    ),
                    node_numeric,
                ],
                dim=-1,
            )
        )

        # Branch 1: behavior graph.
        hidden = initial_hidden

        edge_index = encoded["edge_index"].to(device)
        edge_categorical = encoded["edge_categorical"].to(device)

        edge_hidden = self.edge_input(
            self._categorical_embedding(
                edge_categorical,
                self.edge_embeddings,
            )
        )

        for layer in self.layers:
            hidden = layer(hidden, edge_index, edge_hidden)

        node_scores = self.graph_attention(hidden).squeeze(-1)
        attention = torch.softmax(node_scores, dim=0)

        graph_embedding = (
            attention.unsqueeze(-1) * hidden
        ).sum(dim=0)

        graph_embedding = (
            graph_embedding
            + self.tree_projection(
                encoded["tree_numeric"].to(device).reshape(1, -1)
            ).squeeze(0)
        )

        graph_logits = self.graph_head(graph_embedding).squeeze(-1)

        # Branch 2: candidate graph.
        candidate_embedding = self._candidate_graph_representation(
            initial_hidden,
            encoded,
        )

        # Branch 3: permissions and components.
        manifest_embedding = self._manifest_representation(
            encoded,
            device,
        )

        # Branch 4: candidate paths.
        path_vectors, path_logits = self._path_representations(
            hidden,
            encoded,
        )

        if path_vectors.size(0):
            path_weights = torch.softmax(
                self.path_attention(path_vectors).squeeze(-1),
                dim=0,
            )

            path_summary = (
                path_weights.unsqueeze(-1) * path_vectors
            ).sum(dim=0)

            has_paths = hidden.new_ones(1)
        else:
            path_summary = torch.zeros_like(graph_embedding)
            has_paths = hidden.new_zeros(1)

        final_logits = self.fusion_head(
            torch.cat(
                [
                    graph_embedding,
                    candidate_embedding,
                    manifest_embedding,
                    path_summary,
                    has_paths,
                ],
                dim=-1,
            )
        ).squeeze(-1)

        return {
            "graph_logits": graph_logits,
            "path_logits": path_logits,
            "final_logits": final_logits,
            "graph_embedding": graph_embedding,
            "candidate_embedding": candidate_embedding,
            "manifest_embedding": manifest_embedding,
            "path_embeddings": path_vectors,
            "graph_node_scores": node_scores,
            "graph_node_attention": attention,
        }


# ===========================================================================
# Training loss
# ===========================================================================

def training_loss(
    outputs,
    encoded,
    path_weight=1.0,
    graph_weight=1.0,
    fusion_weight=1.0,
    graph_pos_weight=1.0,
    path_pos_weight=1.0,
):
    """Compute APK-level, fusion, and weakly supervised path losses."""
    _require_torch()

    losses = []
    graph_label = encoded.get("graph_label")

    if graph_label is not None:
        target = outputs["graph_logits"].new_tensor([graph_label])

        graph_weight_tensor = target.new_tensor([graph_pos_weight])

        losses.append(
            graph_weight
            * F.binary_cross_entropy_with_logits(
                outputs["graph_logits"].reshape(1),
                target,
                pos_weight=graph_weight_tensor,
            )
        )

        losses.append(
            fusion_weight
            * F.binary_cross_entropy_with_logits(
                outputs["final_logits"].reshape(1),
                target,
                pos_weight=graph_weight_tensor,
            )
        )

        path_logits = outputs["path_logits"]

        if path_logits.numel():
            if graph_label >= 0.5:
                smooth_max = (
                    torch.logsumexp(path_logits, dim=0)
                    - path_logits.new_tensor(path_logits.numel()).log()
                )

                path_presence_loss = F.softplus(-smooth_max)
            else:
                path_presence_loss = F.binary_cross_entropy_with_logits(
                    path_logits,
                    torch.zeros_like(path_logits),
                )

            losses.append(path_weight * 0.5 * path_presence_loss)

    labeled_paths = [
        (index, label)
        for index, label in enumerate(encoded.get("path_labels", []))
        if label is not None
    ]

    if labeled_paths:
        indexes = torch.tensor(
            [item[0] for item in labeled_paths],
            dtype=torch.long,
            device=outputs["path_logits"].device,
        )

        targets = outputs["path_logits"].new_tensor(
            [item[1] for item in labeled_paths]
        )

        path_weight_tensor = targets.new_tensor([path_pos_weight])

        losses.append(
            path_weight
            * F.binary_cross_entropy_with_logits(
                outputs["path_logits"].index_select(0, indexes),
                targets,
                pos_weight=path_weight_tensor,
            )
        )

    if not losses:
        raise ValueError(
            "Training requires a reviewed APK label or "
            "at least one reviewed path label"
        )

    return sum(losses)


# ===========================================================================
# Prediction and static evidence validation
# ===========================================================================

def _localization_identity(name):
    """Return stable method/class identities for XAIDroid-style aggregation."""
    text = str(name or "")
    if "->" in text:
        class_name = text.split("->", 1)[0]
        return text, class_name
    if "::" in text:
        class_name = text.split("::", 1)[0]
        return text, class_name
    # Native symbols are normally rendered as ``library:function``. Keep the
    # library as the class/container identity rather than inventing a Java
    # class for it.
    if ".so:" in text:
        return text, text.split(":", 1)[0]
    return text, text


def _build_xaidroid_localization(display_names, node_attention, behavior_nodes, edge_index):
    """Aggregate learned attention at method/class level.

    XAIDroid aggregates API attention into methods and classes, then applies
    thresholds to both attention views. This checkpoint exposes node
    attention, but not a separately trained GAT edge-attention head. We
    therefore expose the learned node attention as GAM-style attention and an
    explicit graph-neighborhood context score as a conservative second view;
    it is never mislabeled as learned GAT attention.
    """
    raw = [float(value) for value in node_attention]
    node_names = [str(name) for name in display_names]
    total = sum(max(value, 0.0) for value in raw) or 1.0
    normalized = {
        name: max(raw[index], 0.0) / total
        for index, name in enumerate(node_names)
    }

    neighbors = {index: [] for index in range(len(node_names))}
    if edge_index is not None and getattr(edge_index, "numel", lambda: 0)():
        for source, target in edge_index.detach().cpu().t().tolist():
            if source < len(raw) and target < len(raw):
                neighbors[source].append(target)
                neighbors[target].append(source)

    # A relational context view: a node is supported when its neighboring
    # nodes are also attended. This is deliberately separate from GAM scores.
    context_raw = {}
    for index, name in enumerate(node_names):
        adjacent = neighbors.get(index, [])
        context_raw[name] = (
            sum(max(raw[item], 0.0) for item in adjacent) / len(adjacent)
            if adjacent else 0.0
        )
    context_total = sum(context_raw.values()) or 1.0
    context = {
        name: value / context_total
        for name, value in context_raw.items()
    }

    method_scores = {}
    method_context = {}
    class_scores = {}
    class_context = {}
    for name in node_names:
        method, class_name = _localization_identity(name)
        method_scores[method] = method_scores.get(method, 0.0) + normalized.get(name, 0.0)
        method_context[method] = method_context.get(method, 0.0) + context.get(name, 0.0)
        class_scores[class_name] = class_scores.get(class_name, 0.0) + normalized.get(name, 0.0)
        class_context[class_name] = class_context.get(class_name, 0.0) + context.get(name, 0.0)

    method_threshold = 0.0001
    class_threshold = 0.001
    method_records = [
        {
            "method": method,
            "attention_score": score,
            "edge_context_score": method_context.get(method, 0.0),
            "selected": bool(score >= method_threshold and method_context.get(method, 0.0) >= method_threshold),
        }
        for method, score in method_scores.items()
    ]
    class_records = [
        {
            "class": class_name,
            "attention_score": score,
            "edge_context_score": class_context.get(class_name, 0.0),
            "selected": bool(score >= class_threshold and class_context.get(class_name, 0.0) >= class_threshold),
        }
        for class_name, score in class_scores.items()
    ]
    method_records.sort(key=lambda item: (-item["attention_score"], item["method"]))
    class_records.sort(key=lambda item: (-item["attention_score"], item["class"]))

    return {
        "method_threshold": method_threshold,
        "class_threshold": class_threshold,
        "method_scores": method_records,
        "class_scores": class_records,
        "attention_source": "learned_node_attention",
        "relational_view": "graph_neighborhood_context",
        "selection_rule": "GAM-style attention AND relational context threshold",
        "note": "A separately trained XAIDroid GAT edge-attention head is not present in this checkpoint.",
    }

@torch.no_grad() if torch is not None else (lambda function: function)
def predict_analysis(
    model,
    analysis,
    encoder,
    threshold=0.5,
    device=None,
    encoded=None,
):
    """Return an auditable APK verdict and scored candidate routes."""
    _require_torch()

    device = device or next(model.parameters()).device

    encoded = encoded if encoded is not None else encoder.encode_cached(analysis)

    model.eval()
    outputs = model(encoded)

    graph_probability = float(
        torch.sigmoid(outputs["graph_logits"]).item()
    )

    final_probability = float(
        torch.sigmoid(outputs["final_logits"]).item()
    )

    path_probabilities = (
        torch.sigmoid(outputs["path_logits"])
        .detach()
        .cpu()
        .tolist()
    )

    # Top-K is explanation-only.
    node_scores = outputs["graph_node_scores"]
    node_attention = outputs["graph_node_attention"]

    top_k = max(
        1,
        min(
            node_scores.size(0),
            max(16, math.ceil(node_scores.size(0) * 0.20)),
        ),
    )

    top_indices_tensor = torch.topk(
        node_scores,
        k=top_k,
        dim=0,
    ).indices

    top_indices = top_indices_tensor.detach().cpu().tolist()

    top_scores = (
        node_scores.index_select(
            0,
            top_indices_tensor,
        ).detach().cpu().tolist()
    )

    top_attention = (
        node_attention.index_select(
            0,
            top_indices_tensor,
        ).detach().cpu().tolist()
    )

    display_names = encoded.get(
        "node_display_names",
        encoded["node_names"],
    )

    topk_nodes = []

    for index, score, attention in zip(
        top_indices,
        top_scores,
        top_attention,
    ):
        name = (
            display_names[index]
            if index < len(display_names)
            else "unknown"
        )

        topk_nodes.append({
            "node": name,
            "node_type": "graph_node",
            "attention_score": float(attention),
            "raw_score": float(score),
            "selection_reason": "learned_top_k_attention",
        })

    behavior = analysis.get("behavior_subgraph")
    behavior_nodes = {}

    if isinstance(behavior, dict):
        for item in behavior.get("nodes", []) or []:
            if not isinstance(item, dict):
                continue

            node_id = (
                item.get("id")
                or item.get("name")
                or item.get("function")
                or item.get("symbol")
            )

            if node_id is not None:
                behavior_nodes[str(node_id)] = item.get(
                    "entity_type",
                    "graph_node",
                )

    for item in topk_nodes:
        item["node_type"] = behavior_nodes.get(
            str(item["node"]),
            "graph_node",
        )

    # XAIDroid-style localization: project learned graph attention onto each
    # candidate route. This is an explanation/localization signal, not a hard
    # maliciousness label.
    node_attention_by_name = {
        str(name): float(score)
        for name, score in zip(display_names, node_attention.detach().cpu().tolist())
    }
    localization = _build_xaidroid_localization(
        display_names,
        node_attention.detach().cpu().tolist(),
        behavior_nodes,
        encoded.get("edge_index"),
    )
    method_localization = {
        item["method"]: item for item in localization["method_scores"]
    }
    class_localization = {
        item["class"]: item for item in localization["class_scores"]
    }

    # -----------------------------------------------------------------------
    # Score candidate paths.
    # -----------------------------------------------------------------------

    scored_paths = []
    malicious_paths = []

    for index, (path, probability) in enumerate(
        zip(encoded["path_records"], path_probabilities)
    ):
        path_valid, path_validity_reason = validate_candidate_path(path)

        evidence_score, evidence_reasons = score_path_evidence(path)
        evidence_probability = evidence_score / 100.0

        boundary_evidence = path.get("boundary_evidence")
        data_flow = path.get("data_flow")

        evidence_available = bool(
            (
                isinstance(boundary_evidence, dict)
                and boundary_evidence
            )
            or (
                isinstance(data_flow, dict)
                and data_flow
            )
        )

        if evidence_available:
            combined_probability = (
                0.75 * float(probability)
                + 0.25 * evidence_probability
            )
        else:
            combined_probability = float(probability)

        sink_semantics_record = (
            path.get("sink_semantics", {})
            or sink_semantics(path.get("sink", {}) or {})
            or {}
        )

        boundary_evidence = boundary_evidence or {}
        data_flow = data_flow or {}

        data_leaves_app = boundary_evidence.get("data_leaves_app")
        data_leaves_device = boundary_evidence.get("data_leaves_device")

        if data_leaves_app is None:
            data_leaves_app, _inferred_channel = classify_sink_boundary(
                path.get("sink", {}) or {}
            )

        if data_leaves_device is None:
            data_leaves_device, _ = classify_sink_device_egress(
                path.get("sink", {}) or {}
            )

        if (
            combined_probability >= 0.85
            and evidence_score >= 60
            and sink_semantics_record.get("role")
            not in {"connection_setup", "callback_or_result"}
        ):
            presentation_confidence = "high"

        elif combined_probability >= 0.65 or evidence_score >= 45:
            presentation_confidence = "medium"

        else:
            presentation_confidence = "low"

        egress_tier = boundary_evidence.get("egress_tier")

        if egress_tier not in {"high", "medium", "low"}:
            egress_tier = (
                "high"
                if data_leaves_device is True
                else (
                    "medium"
                    if (
                        data_leaves_app is True
                        and data_flow.get("data_flow_supported") is True
                        and sink_semantics_record.get("confidence") != "low"
                    )
                    else "low"
                )
            )

        threshold_crossed = bool(
            path_valid and combined_probability >= threshold
        )

        potential_exfiltration = bool(
            data_leaves_device is True or evidence_score >= 80
        )

        record = {
            "path_id": path.get("path_id", f"path_{index:04d}"),
            "model_probability": float(probability),
            "evidence_score": evidence_score,
            "evidence_probability": evidence_probability,
            "evidence_available": evidence_available,
            "malicious_probability": combined_probability,
            "presentation_confidence": presentation_confidence,
            "path_valid": path_valid,
            "path_validity_reason": path_validity_reason,
            "egress_tier": egress_tier,
            "threshold_crossed": threshold_crossed,
            "malicious": bool(
                threshold_crossed
                and presentation_confidence != "low"
            ),
            "nodes": list(path.get("nodes", [])),
            "source": path.get("source", {}),
            "sink": path.get("sink", {}),
            "network_endpoints": data_flow.get(
                "network_endpoints",
                {"urls": [], "ip_addresses": []},
            ),
            "boundary": path.get("boundary"),
            "data_flow": path.get("data_flow", {}),
            "boundary_evidence": {
                **boundary_evidence,
                "data_leaves_app": data_leaves_app,
                "data_leaves_device": data_leaves_device,
                "egress_tier": egress_tier,
            },
            "potential_exfiltration": potential_exfiltration,
            "evidence_reasons": evidence_reasons,
            "sink_semantics": sink_semantics_record,
            "execution_evidence": path.get("execution_evidence", {}),
            "persistence_evidence": path.get("persistence_evidence", {}),
            "reachability": path.get("reachability", {}),
        }

        route_attention = [
            (node, node_attention_by_name.get(str(node), 0.0))
            for node in path.get("nodes", [])
        ]
        route_attention = [item for item in route_attention if item[1] > 0.0]
        localized_nodes = [
            {
                "node": node,
                "attention_score": score,
                "node_type": behavior_nodes.get(str(node), "graph_node"),
            }
            for node, score in sorted(
                route_attention,
                key=lambda item: (-item[1], str(item[0])),
            )[:5]
        ]
        record["localization_score"] = (
            max((score for _node, score in route_attention), default=0.0)
        )
        record["localized_nodes"] = localized_nodes
        route_methods = []
        route_classes = []
        for node in path.get("nodes", []):
            method_name, class_name = _localization_identity(node)
            method_item = method_localization.get(method_name)
            class_item = class_localization.get(class_name)
            if method_item and method_item["selected"]:
                route_methods.append(method_item)
            if class_item and class_item["selected"]:
                route_classes.append(class_item)
        record["localized_methods"] = sorted(
            {item["method"]: item for item in route_methods}.values(),
            key=lambda item: (-item["attention_score"], item["method"]),
        )[:5]
        record["localized_classes"] = sorted(
            {item["class"]: item for item in route_classes}.values(),
            key=lambda item: (-item["attention_score"], item["class"]),
        )[:5]
        # XAIDroid's method-level score is the route localization score; the
        # raw node maximum above remains available through localized_nodes.
        record["localization_score"] = max(
            (
                method_localization.get(_localization_identity(node)[0], {}).get(
                    "attention_score", 0.0
                )
                for node in path.get("nodes", [])
            ),
            default=record["localization_score"],
        )

        scored_paths.append(record)

        if record["malicious"]:
            malicious_paths.append(record)

    # -----------------------------------------------------------------------
    # Path availability status.
    # -----------------------------------------------------------------------

    all_candidate_count = len(
        analysis.get("candidate_paths", []) or []
    )

    has_explicit_detection_set = "detection_paths" in analysis

    if encoded["path_records"]:
        path_status = "candidate_paths_scored"

    elif has_explicit_detection_set and all_candidate_count:
        path_status = "review_only_candidates"

    elif encoded["graph_quality"] in {
        "full_unified_graph",
        "behavior_heterogeneous_subgraph",
        "compact_unified_graph",
        "compact_indexed_graph",
    }:
        path_status = "no_candidate_path"

    else:
        path_status = "analysis_incomplete"

    # -----------------------------------------------------------------------
    # APK-level evidence calibration.
    # -----------------------------------------------------------------------

    evidence_paths = (
        analysis.get("detection_paths")
        if analysis.get("detection_paths")
        else analysis.get("candidate_paths", [])
    )

    evidence_scores = []
    evidence_present = False

    for candidate in evidence_paths or []:
        if not isinstance(candidate, dict):
            continue

        boundary = candidate.get("boundary_evidence")
        flow = candidate.get("data_flow")

        if (
            isinstance(boundary, dict) and boundary
        ) or (
            isinstance(flow, dict) and flow
        ):
            evidence_present = True

        evidence_scores.append(score_path_evidence(candidate)[0])

    evidence_prior = max(evidence_scores, default=0) / 100.0
    raw_final_probability = final_probability

    if evidence_present:
        final_probability = (
            0.75 * raw_final_probability
            + 0.25 * evidence_prior
        )

    final_confidence = (
        "high"
        if final_probability >= 0.85
        else (
            "medium"
            if final_probability >= 0.65
            else "low"
        )
    )

    final_threshold_crossed = bool(final_probability >= threshold)

    verdict = (
        "malicious"
        if final_threshold_crossed and final_confidence != "low"
        else (
            "needs_review"
            if final_threshold_crossed
            else "not_malicious"
        )
    )

    return {
        "verdict": verdict,
        "probability": final_probability,
        "raw_final_probability": raw_final_probability,
        "evidence_probability": evidence_prior,
        "evidence_status": (
            "confirmed_route_evidence"
            if evidence_prior >= 0.80
            else (
                "weak_route_evidence"
                if evidence_present
                else "evidence_unavailable"
            )
        ),
        "presentation_confidence": final_confidence,
        "threshold_crossed": final_threshold_crossed,
        "threshold": float(threshold),
        "graph_malware_probability": graph_probability,
        "candidate_path_count": (
            all_candidate_count or len(scored_paths)
        ),
        "review_candidate_path_count": max(
            0,
            (all_candidate_count or len(scored_paths))
            - len(malicious_paths),
        ),
        "model_malicious_path_count": len(malicious_paths),
        "path_status": path_status,
        "malicious_paths": malicious_paths,
        "path_scores": scored_paths,
        "analysis_quality": encoded["graph_quality"],
        "candidate_graph": encoded["candidate_graph"],
        "source_sink_graph": encoded["source_sink_graph"],
        "top_k_nodes": topk_nodes,
        "localization": localization,
        "input": encoded.get("analysis_input"),
    }


# ===========================================================================
# Checkpoint and analysis I/O
# ===========================================================================

def save_checkpoint(
    path,
    model,
    encoder,
    optimizer=None,
    epoch=None,
    metadata=None,
):
    _require_torch()

    payload = {
        "model_state_dict": model.state_dict(),
        "model_config": {
            "hidden_size": model.hidden_size,
            "graph_layers": model.graph_layers,
            "max_path_length": model.max_path_length,
        },
        "encoder": encoder.to_dict(),
        "epoch": epoch,
    }

    if metadata:
        payload["detection"] = dict(metadata)

    if optimizer is not None:
        payload["optimizer_state_dict"] = optimizer.state_dict()

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    torch.save(payload, path)


def load_checkpoint(path, device="cpu"):
    _require_torch()

    checkpoint = torch.load(
        path,
        map_location=device,
        weights_only=False,
    )

    encoder = AnalysisFeatureEncoder.from_dict(
        checkpoint["encoder"]
    )

    model = GraphPathClassifier(
        encoder,
        **checkpoint.get("model_config", {}),
    )

    model.load_state_dict(checkpoint["model_state_dict"])
    model.to(device)
    model.eval()

    return model, encoder, checkpoint


def load_analysis(path):
    with Path(path).open(encoding="utf-8") as stream:
        return json.load(stream)
