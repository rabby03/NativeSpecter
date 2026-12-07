"""Optional graph/path malware models for NativeSpecter analysis reports.

The static analyzer remains the source of truth for graph construction and
candidate-path discovery.  This module adds two learned components around
that evidence:

* a graph-level classifier over the unified Java/native semantic graph; and
* a path scorer over the candidate routes already produced by ``graph.py``.

PyTorch is optional.  Importing NativeSpecter does not require it; model
construction, training, and inference raise a focused error when it is not
installed.  The implementation intentionally avoids PyTorch Geometric so the
model can consume the repository's JSON reports directly.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path

from .graph import build_candidate_graph, build_source_sink_graph, build_unified_graph
from .evidence import (classify_sink_boundary, classify_sink_device_egress,
                       score_path_evidence, sink_semantics,
                       validate_candidate_path)

try:  # Keep static-analysis-only installations lightweight.
    import torch
    from torch import nn
    from torch.nn import functional as F
except ImportError:  # pragma: no cover - exercised only without the optional extra
    torch = None
    nn = None
    F = None


if nn is None:  # Allow importing feature helpers without the optional package.
    class _MissingModule:
        def __init__(self, *args, **kwargs):
            raise RuntimeError(
                "The graph/path model requires PyTorch. Install it with "
                "pip install -e '.[ml]'"
            )

    class _MissingNN:
        Module = _MissingModule

    nn = _MissingNN()


NODE_CATEGORICAL_FIELDS = ("node_kind", "language", "api_type", "category", "library")
EDGE_CATEGORICAL_FIELDS = ("kind", "direction", "resolution")
PATH_CATEGORICAL_FIELDS = (
    "boundary", "channel", "confidence",
    "source_category", "sink_category",
)
NODE_NUMERIC_FIELDS = ("is_source", "is_sink", "is_external", "in_degree", "out_degree")
PATH_NUMERIC_FIELDS = (
    "length", "java_nodes", "native_nodes", "jni_boundaries", "data_leaves_device",
    "data_flow_candidate", "potential_exfiltration",
    "route_exact", "edge_ambiguity_count",
    "source_tree_nodes", "source_tree_edges", "source_tree_sinks",
    "source_tree_branches", "source_tree_shared_nodes",
)
TREE_NUMERIC_FIELDS = (
    "node_count", "edge_count", "sink_count", "branch_count", "shared_node_count",
)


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
    """Bound non-negative graph-size counts while preserving binary features."""
    return math.log1p(max(0.0, _number(value)))


def _binary_label(value):
    """Convert reviewed sample/path labels to 0/1; unknown stays ``None``."""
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
            label = _binary_label(annotation.get(key))
            if label is not None:
                return label
    return None


def _node_name(node):
    if isinstance(node, str):
        return _training_symbol(node)
    if isinstance(node, dict):
        value = node.get("id") or node.get("name") or node.get("function") or node.get("symbol")
        return _training_symbol(value)
    return None


def _training_symbol(value):
    """Use the native function name, excluding its library qualifier."""
    value = str(value or "")
    library, function = value.split(":", 1) if ":" in value else ("", value)
    if library.lower().endswith(".so") and function:
        return function
    return value


def _node_language(name, node):
    language = node.get("language") or node.get("lang") if isinstance(node, dict) else None
    if language:
        return _text(language)
    name = _text(name)
    if ":" in name and name.split(":", 1)[0].lower().endswith(".so"):
        return "native"
    if name.startswith("L") and "->" in name:
        return "java"
    return "unknown"


def _analysis_graph_parts(analysis):
    """Normalize full and compact analysis reports to graph records.

    Full analysis contains ``unified_graph``.  Older/native reports may only
    have ``functions`` and ``edges``.  Fast APK reports can contain neither,
    so the final fallback creates a compact evidence graph from candidate
    paths and findings and marks its quality accordingly.
    """
    behavior = analysis.get("behavior_subgraph")
    if isinstance(behavior, dict) and behavior.get("nodes"):
        # Train/infer on the focused behavior slice; retain the full graph in
        # the report for context and explanation.
        return ([dict(item) for item in behavior.get("nodes", []) if isinstance(item, dict)],
                [dict(item) for item in behavior.get("edges", []) if isinstance(item, dict)],
                "behavior_heterogeneous_subgraph")
    unified = analysis.get("unified_graph")
    if isinstance(unified, dict) and unified.get("nodes") is not None:
        nodes = [dict(item) for item in unified.get("nodes", []) if isinstance(item, dict)]
        edges = [dict(item) for item in unified.get("edges", []) if isinstance(item, dict)]
        return nodes, edges, "full_unified_graph"

    compact_graph = analysis.get("graph")
    if isinstance(compact_graph, dict) and compact_graph.get("nodes") is not None:
        if compact_graph.get("encoding") == "indexed_v1":
            node_vocab = compact_graph.get("node_vocab", {})
            node_rows = compact_graph.get("nodes", [])
            nodes = []
            for row in node_rows:
                if not isinstance(row, list) or not row:
                    continue
                name = row[0]
                node = {"name": name}
                fields = compact_graph.get("node_fields", [])
                for index, field in enumerate(fields[1:], start=1):
                    value = row[index] if index < len(row) else 0
                    if field == "is_external":
                        node[field] = bool(value)
                    else:
                        values = node_vocab.get(field, ["unknown"])
                        node[field] = values[value] if isinstance(value, int) and value < len(values) else "unknown"
                nodes.append(node)
            edge_vocab = compact_graph.get("edge_vocab", {})
            edge_fields = compact_graph.get("edge_fields", [])
            edges = []
            for row in compact_graph.get("edges", []):
                if not isinstance(row, list) or len(row) < 2:
                    continue
                source_index, target_index = row[0], row[1]
                if not (isinstance(source_index, int) and isinstance(target_index, int)):
                    continue
                if source_index >= len(nodes) or target_index >= len(nodes):
                    continue
                edge = {
                    "caller": nodes[source_index]["name"],
                    "callee": nodes[target_index]["name"],
                }
                for index, field in enumerate(edge_fields[2:], start=2):
                    values = edge_vocab.get(field, ["unknown"])
                    value = row[index] if index < len(row) else 0
                    edge[field] = values[value] if isinstance(value, int) and value < len(values) else "unknown"
                edges.append(edge)
            return nodes, edges, "compact_indexed_graph"
        nodes = [dict(item) for item in compact_graph.get("nodes", [])
                 if isinstance(item, dict)]
        edges = [dict(item) for item in compact_graph.get("edges", [])
                 if isinstance(item, dict)]
        return nodes, edges, "compact_unified_graph"

    functions = analysis.get("functions") or []
    edges = analysis.get("edges") or []
    if functions or edges:
        unified = build_unified_graph(
            functions, edges, fallback_file=analysis.get("input"),
        )
        return unified.get("nodes", []), unified.get("edges", []), "reconstructed_unified_graph"

    nodes = []
    seen = set()
    for path in analysis.get("candidate_paths", []) or []:
        for name in path.get("nodes", []) if isinstance(path, dict) else []:
            if name not in seen:
                seen.add(name)
                nodes.append({"name": name})
    for finding in analysis.get("findings", []) or []:
        name = finding.get("symbol") if isinstance(finding, dict) else None
        if name and name not in seen:
            seen.add(name)
            nodes.append({"name": name})
    edges = []
    for path in analysis.get("candidate_paths", []) or []:
        route = path.get("nodes", []) if isinstance(path, dict) else []
        edges.extend({"caller": caller, "callee": callee, "kind": "candidate_route"}
                     for caller, callee in zip(route, route[1:]))
    return nodes, edges, "compact_path_graph"


def _analysis_tree_parts(analysis):
    """Return the persisted or reconstructed shared candidate-path views."""
    candidate = analysis.get("candidate_graph")
    source_sink = analysis.get("source_sink_graph")
    paths = analysis.get("candidate_paths", []) or []
    if not isinstance(candidate, dict):
        candidate = build_candidate_graph(paths)
    if not isinstance(source_sink, dict):
        source_sink = build_source_sink_graph(paths)
    stats = candidate.get("statistics", {})
    values = [
        _count_feature(stats.get("node_count")), _count_feature(stats.get("edge_count")),
        _count_feature(stats.get("sink_count")), _count_feature(stats.get("branch_count")),
        _count_feature(stats.get("shared_node_count")),
    ]
    tree_by_source = {}
    for tree in source_sink.get("trees", []) if isinstance(source_sink, dict) else []:
        if not isinstance(tree, dict) or not tree.get("source"):
            continue
        tree_by_source[tree["source"]] = tree.get("statistics", {}) or {}
    return candidate, source_sink, values, tree_by_source


def _model_paths(analysis):
    """Return primary detection paths, with compatibility for old reports."""
    if "detection_paths" in analysis:
        return analysis.get("detection_paths") or []
    return analysis.get("candidate_paths", []) or []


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
    values = findings_by_symbol.get(name, [])
    for item in values:
        if item.get("category"):
            return item["category"]
    return "unknown"


def _library_for_node(name, findings_by_symbol, node):
    if isinstance(node, dict):
        for key in ("api_library", "library", "container"):
            if node.get(key):
                return node[key]
    values = findings_by_symbol.get(name, [])
    for item in values:
        for key in ("api_library", "library"):
            if item.get(key):
                return item[key]
    return "unknown"


class AnalysisFeatureEncoder:
    """Fit categorical vocabularies and encode analysis JSON for the models."""

    def __init__(self, vocabularies=None):
        self.vocabularies = vocabularies or {}
        for field in NODE_CATEGORICAL_FIELDS + EDGE_CATEGORICAL_FIELDS + PATH_CATEGORICAL_FIELDS:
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
        for analysis in analyses:
            nodes, edges, _quality = _analysis_graph_parts(analysis)
            _roles, findings_by_symbol = _finding_roles(analysis)
            for node in nodes:
                name = _node_name(node) or "unknown"
                self._add("node_kind", node.get("entity_type") or
                          ("external" if node.get("is_external") else "function"))
                self._add("language", _node_language(name, node))
                self._add("api_type", node.get("api_type") or "unknown")
                self._add("category", _category_for_node(name, findings_by_symbol))
                self._add("library", _library_for_node(name, findings_by_symbol, node))
            for edge in edges:
                self._add("kind", edge.get("kind") or "call")
                self._add("direction", edge.get("direction") or "unknown")
                self._add("resolution", edge.get("resolution") or "unknown")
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
                    # Keep the existing model field, but feed it the
                    # operation-level semantic ID so setup/callback/staging
                    # roles are learnable without changing checkpoint shape.
                    "sink_category": (
                        (sink_semantics(sink) or {}).get("id")
                        or sink.get("category")
                    ),
                }
                for field, value in values.items():
                    self._add(field, value)
        return self

    def to_dict(self):
        return {"vocabularies": self.vocabularies}

    @classmethod
    def from_dict(cls, value):
        return cls((value or {}).get("vocabularies", {}))

    def sizes(self):
        return {field: len(values) for field, values in self.vocabularies.items()}

    def encode(self, analysis):
        _require_torch()
        nodes, edges, quality = _analysis_graph_parts(analysis)
        candidate_graph, source_sink_graph, tree_values, tree_by_source = _analysis_tree_parts(analysis)
        roles, findings_by_symbol = _finding_roles(analysis)
        node_names = []
        node_display_names = []
        node_records = []
        seen = set()
        for node in nodes:
            name = _node_name(node)
            if not name or name in seen:
                continue
            seen.add(name)
            node_names.append(name)
            raw_name = (node.get("id") or node.get("name") or node.get("function") or
                        node.get("symbol")) if isinstance(node, dict) else node
            node_display_names.append(str(raw_name or name))
            node_records.append(node)
        for edge in edges:
            for key in ("caller", "from", "callee", "to"):
                name = _training_symbol(edge.get(key))
                if name and name not in seen:
                    seen.add(name)
                    node_names.append(name)
                    node_display_names.append(str(edge.get(key)))
                    node_records.append({"name": name})
        if not node_names:
            node_names = ["<empty_graph>"]
            node_display_names = ["<empty_graph>"]
            node_records = [{"name": "<empty_graph>"}]
        node_index = {name: index for index, name in enumerate(node_names)}
        indegree = defaultdict(int)
        outdegree = defaultdict(int)
        normalized_edges = []
        for edge in edges:
            caller = _training_symbol(edge.get("caller", edge.get("from", edge.get("source"))))
            callee = _training_symbol(edge.get("callee", edge.get("to", edge.get("target"))))
            if caller not in node_index or callee not in node_index:
                continue
            indegree[callee] += 1
            outdegree[caller] += 1
            normalized_edges.append((caller, callee, edge))

        node_categorical = []
        node_numeric = []
        for name, node in zip(node_names, node_records):
            role = roles.get(name, set())
            node_categorical.append([
                self._id("node_kind", node.get("entity_type") or
                         ("external" if node.get("is_external") else "function")),
                self._id("language", _node_language(name, node)),
                self._id("api_type", node.get("api_type") or "unknown"),
                self._id("category", _category_for_node(name, findings_by_symbol)),
                self._id("library", _library_for_node(name, findings_by_symbol, node)),
            ])
            node_numeric.append([
                float("source" in role), float("sink" in role),
                float(bool(node.get("is_external", False))),
                _count_feature(indegree[name]), _count_feature(outdegree[name]),
            ])

        edge_index = []
        edge_categorical = []
        for caller, callee, edge in normalized_edges:
            edge_index.append([node_index[caller], node_index[callee]])
            edge_categorical.append([
                self._id("kind", edge.get("kind") or "call"),
                self._id("direction", edge.get("direction") or "unknown"),
                self._id("resolution", edge.get("resolution") or "unknown"),
            ])

        path_records = []
        path_node_indices = []
        path_categorical = []
        path_numeric = []
        path_labels = []
        for path in _model_paths(analysis):
            if not isinstance(path, dict):
                continue
            route = [name for name in (_training_symbol(node) for node in path.get("nodes", []))
                     if name in node_index]
            if not route:
                continue
            flow = path.get("data_flow", {}) or {}
            boundary = path.get("boundary_evidence", {}) or {}
            source = path.get("source", {}) or {}
            sink = path.get("sink", {}) or {}
            source_name = _training_symbol(source.get("symbol")) or source.get("api") or route[0]
            source_tree = tree_by_source.get(source_name, {})
            sink_semantic = sink_semantics(sink) or {}
            inferred_leaves, _inferred_channel = classify_sink_device_egress(sink)
            if boundary.get("data_leaves_device") is not None:
                inferred_leaves = boundary.get("data_leaves_device", inferred_leaves)
            inferred_exfiltration = (
                flow.get("data_flow_supported") is True
                and inferred_leaves is True
            )
            languages = [_node_language(name, node_records[node_index[name]]) for name in route]
            path_node_indices.append([node_index[name] for name in route])
            path_categorical.append([
                self._id("boundary", path.get("boundary")),
                self._id("channel", boundary.get("channel")),
                self._id("confidence", flow.get("confidence")),
                self._id("source_category", source.get("category")),
                self._id("sink_category", sink_semantic.get("id") or sink.get("category")),
            ])
            path_numeric.append([
                _count_feature(max(0, len(route) - 1)),
                float(sum(language == "java" for language in languages)),
                float(sum(language == "native" for language in languages)),
                _number((path.get("alias_analysis", {}) or {}).get("jni_boundary_count")),
                _number(boundary.get("data_leaves_device"), -1.0),
                _number(flow.get("data_flow_candidate", flow.get("data_flow_supported"))),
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

        return {
            "node_names": node_names,
            "node_display_names": node_display_names,
            "node_categorical": torch.tensor(node_categorical, dtype=torch.long),
            "node_numeric": torch.tensor(node_numeric, dtype=torch.float32),
            "edge_index": torch.tensor(edge_index, dtype=torch.long).t().contiguous()
            if edge_index else torch.empty((2, 0), dtype=torch.long),
            "edge_categorical": torch.tensor(edge_categorical, dtype=torch.long)
            if edge_categorical else torch.empty((0, len(EDGE_CATEGORICAL_FIELDS)), dtype=torch.long),
            "path_node_indices": [torch.tensor(item, dtype=torch.long) for item in path_node_indices],
            "path_categorical": torch.tensor(path_categorical, dtype=torch.long)
            if path_categorical else torch.empty((0, len(PATH_CATEGORICAL_FIELDS)), dtype=torch.long),
            "path_numeric": torch.tensor(path_numeric, dtype=torch.float32)
            if path_numeric else torch.empty((0, len(PATH_NUMERIC_FIELDS)), dtype=torch.float32),
            "path_records": path_records,
            "graph_label": _sample_label(analysis),
            "path_labels": path_labels,
            "graph_quality": quality,
            "candidate_graph": candidate_graph,
            "source_sink_graph": source_sink_graph,
            "tree_numeric": torch.tensor(tree_values, dtype=torch.float32),
            "analysis_input": analysis.get("input"),
        }


class _TypedGraphLayer(nn.Module):
    def __init__(self, hidden_size, edge_size):
        super().__init__()
        self.self_projection = nn.Linear(hidden_size, hidden_size)
        self.in_projection = nn.Linear(hidden_size + edge_size, hidden_size)
        self.out_projection = nn.Linear(hidden_size + edge_size, hidden_size)
        self.update = nn.Linear(hidden_size * 3, hidden_size)
        self.norm = nn.LayerNorm(hidden_size)

    def forward(self, hidden, edge_index, edge_hidden):
        message_size = hidden.size(1) + edge_hidden.size(1)
        incoming = torch.zeros((hidden.size(0), message_size), device=hidden.device)
        outgoing = torch.zeros((hidden.size(0), message_size), device=hidden.device)
        incoming_count = torch.zeros(hidden.size(0), 1, device=hidden.device)
        outgoing_count = torch.zeros(hidden.size(0), 1, device=hidden.device)
        if edge_index.numel():
            source, target = edge_index[0], edge_index[1]
            incoming.index_add_(0, target, torch.cat([hidden[source], edge_hidden], dim=-1))
            outgoing.index_add_(0, source, torch.cat([hidden[target], edge_hidden], dim=-1))
            incoming_count.index_add_(0, target, torch.ones((source.numel(), 1), device=hidden.device))
            outgoing_count.index_add_(0, source, torch.ones((source.numel(), 1), device=hidden.device))
        incoming = self.in_projection(incoming / incoming_count.clamp_min(1.0))
        outgoing = self.out_projection(outgoing / outgoing_count.clamp_min(1.0))
        updated = self.update(torch.cat([self.self_projection(hidden), incoming, outgoing], dim=-1))
        return self.norm(hidden + F.gelu(updated))


class GraphPathClassifier(nn.Module):
    """Graph-level APK classifier plus candidate-path scorer.

    The model consumes one encoded analysis at a time.  That keeps variable
    graph sizes and zero-path samples straightforward and is sufficient for
    an auditable first training pipeline; batching can be added later with a
    disjoint-graph collator.
    """

    def __init__(self, encoder, hidden_size=128, graph_layers=3, max_path_length=256):
        _require_torch()
        super().__init__()
        self.encoder_sizes = encoder.sizes()
        self.hidden_size = hidden_size
        self.graph_layers = graph_layers
        self.max_path_length = max_path_length
        categorical_size = 24
        self.node_embeddings = nn.ModuleList(
            nn.Embedding(self.encoder_sizes[field], categorical_size)
            for field in NODE_CATEGORICAL_FIELDS
        )
        self.edge_embeddings = nn.ModuleList(
            nn.Embedding(self.encoder_sizes[field], categorical_size)
            for field in EDGE_CATEGORICAL_FIELDS
        )
        self.path_embeddings = nn.ModuleList(
            nn.Embedding(self.encoder_sizes[field], categorical_size)
            for field in PATH_CATEGORICAL_FIELDS
        )
        self.node_input = nn.Linear(
            categorical_size * len(NODE_CATEGORICAL_FIELDS) + len(NODE_NUMERIC_FIELDS), hidden_size
        )
        self.edge_input = nn.Linear(categorical_size * len(EDGE_CATEGORICAL_FIELDS), hidden_size)
        self.layers = nn.ModuleList(_TypedGraphLayer(hidden_size, hidden_size)
                                    for _ in range(graph_layers))
        self.graph_attention = nn.Linear(hidden_size, 1)
        self.tree_projection = nn.Linear(len(TREE_NUMERIC_FIELDS), hidden_size)
        self.graph_head = nn.Sequential(nn.Linear(hidden_size, hidden_size), nn.GELU(), nn.Linear(hidden_size, 1))
        self.position_embedding = nn.Embedding(max_path_length, hidden_size)
        transformer_layer = nn.TransformerEncoderLayer(
            d_model=hidden_size, nhead=4, dim_feedforward=hidden_size * 2,
            dropout=0.1, batch_first=True, activation="gelu",
        )
        self.path_transformer = nn.TransformerEncoder(transformer_layer, num_layers=2)
        self.path_metadata = nn.Linear(
            categorical_size * len(PATH_CATEGORICAL_FIELDS) + len(PATH_NUMERIC_FIELDS), hidden_size
        )
        self.path_projection = nn.Linear(hidden_size * 4 + hidden_size, hidden_size)
        self.path_head = nn.Sequential(nn.Linear(hidden_size, hidden_size), nn.GELU(), nn.Linear(hidden_size, 1))
        self.path_attention = nn.Linear(hidden_size, 1)
        self.fusion_head = nn.Sequential(
            nn.Linear(hidden_size * 2 + 1, hidden_size), nn.GELU(), nn.Linear(hidden_size, 1)
        )

    def _categorical_embedding(self, values, embeddings):
        if values.numel() == 0:
            return values.new_zeros((*values.shape[:-1], len(embeddings) * 24), dtype=torch.float32)
        return torch.cat([embedding(values[..., index])
                          for index, embedding in enumerate(embeddings)], dim=-1)

    def _path_representations(self, hidden, encoded):
        path_vectors = []
        for route in encoded["path_node_indices"]:
            route = route.to(hidden.device)
            route_hidden = hidden.index_select(0, route)
            length = min(route_hidden.size(0), self.max_path_length)
            route_hidden = route_hidden[:length] + self.position_embedding(
                torch.arange(length, device=hidden.device)
            )
            transformed = self.path_transformer(route_hidden.unsqueeze(0)).squeeze(0)
            mean = transformed.mean(dim=0)
            maximum = transformed.max(dim=0).values
            endpoints = torch.cat([transformed[0], transformed[-1]], dim=-1)
            path_vectors.append(torch.cat([mean, maximum, endpoints], dim=-1))
        if not path_vectors:
            return hidden.new_empty((0, self.hidden_size)), hidden.new_empty((0,))
        route_vectors = torch.stack(path_vectors)
        metadata = self._categorical_embedding(
            encoded["path_categorical"].to(hidden.device), self.path_embeddings
        )
        metadata = torch.cat([metadata, encoded["path_numeric"].to(hidden.device)], dim=-1)
        metadata = self.path_metadata(metadata)
        route_vectors = self.path_projection(torch.cat([route_vectors, metadata], dim=-1))
        return route_vectors, self.path_head(route_vectors).squeeze(-1)

    def forward(self, encoded):
        device = next(self.parameters()).device
        node_categorical = encoded["node_categorical"].to(device)
        node_numeric = encoded["node_numeric"].to(device)
        hidden = self.node_input(torch.cat([
            self._categorical_embedding(node_categorical, self.node_embeddings), node_numeric,
        ], dim=-1))
        edge_index = encoded["edge_index"].to(device)
        edge_categorical = encoded["edge_categorical"].to(device)
        edge_hidden = self.edge_input(self._categorical_embedding(edge_categorical, self.edge_embeddings))
        for layer in self.layers:
            hidden = layer(hidden, edge_index, edge_hidden)
        # Use soft attention over the complete graph.  Hard Top-K pooling was
        # intentionally removed from the trainable representation: it can
        # discard high-priority behavior (for example screen capture) before
        # the graph and fusion losses see it.  Node scores remain available
        # for optional explanation-time ranking.
        node_scores = self.graph_attention(hidden).squeeze(-1)
        attention = torch.softmax(node_scores, dim=0)
        graph_embedding = (attention.unsqueeze(-1) * hidden).sum(dim=0)
        graph_embedding = graph_embedding + self.tree_projection(
            encoded["tree_numeric"].to(device).reshape(1, -1)
        ).squeeze(0)
        graph_logits = self.graph_head(graph_embedding).squeeze(-1)
        path_vectors, path_logits = self._path_representations(hidden, encoded)
        if path_vectors.size(0):
            path_weights = torch.softmax(self.path_attention(path_vectors).squeeze(-1), dim=0)
            path_summary = (path_weights.unsqueeze(-1) * path_vectors).sum(dim=0)
            has_paths = hidden.new_ones(1)
        else:
            path_summary = torch.zeros_like(graph_embedding)
            has_paths = hidden.new_zeros(1)
        final_logits = self.fusion_head(torch.cat([
            graph_embedding, path_summary, has_paths,
        ], dim=-1)).squeeze(-1)
        return {
            "graph_logits": graph_logits,
            "path_logits": path_logits,
            "final_logits": final_logits,
            "graph_embedding": graph_embedding,
            "path_embeddings": path_vectors,
            "graph_node_scores": node_scores,
            "graph_node_attention": attention,
        }


def training_loss(outputs, encoded, path_weight=1.0, graph_weight=1.0, fusion_weight=1.0,
                  graph_pos_weight=1.0, path_pos_weight=1.0):
    """Compute graph, fusion, and weakly supervised path losses.

    APK labels are multiple-instance labels for candidate paths: a malicious
    APK needs at least one suspicious route, while benign APKs should not make
    any route suspicious. Reviewed path labels, when present, add direct
    supervision on top of this learned-from-APK objective.
    """
    _require_torch()
    losses = []
    graph_label = encoded.get("graph_label")
    if graph_label is not None:
        target = outputs["graph_logits"].new_tensor([graph_label])
        graph_weight_tensor = target.new_tensor([graph_pos_weight])
        losses.append(graph_weight * F.binary_cross_entropy_with_logits(
            outputs["graph_logits"].reshape(1), target, pos_weight=graph_weight_tensor,
        ))
        losses.append(fusion_weight * F.binary_cross_entropy_with_logits(
            outputs["final_logits"].reshape(1), target, pos_weight=graph_weight_tensor,
        ))
        path_logits = outputs["path_logits"]
        if path_logits.numel():
            if graph_label >= 0.5:
                # At least one path explains a malicious APK. logsumexp is a
                # smooth multiple-instance approximation to max(path score).
                smooth_max = torch.logsumexp(path_logits, dim=0) - path_logits.new_tensor(path_logits.numel()).log()
                path_presence_loss = F.softplus(-smooth_max)
            else:
                # A benign APK should not contain a high-scoring candidate
                # route, so suppress every unreviewed path score.
                path_presence_loss = F.binary_cross_entropy_with_logits(
                    path_logits, torch.zeros_like(path_logits),
                )
            losses.append(path_weight * 0.5 * path_presence_loss)
    labeled_paths = [
        (index, label) for index, label in enumerate(encoded.get("path_labels", []))
        if label is not None
    ]
    if labeled_paths:
        indexes = torch.tensor([item[0] for item in labeled_paths], dtype=torch.long,
                               device=outputs["path_logits"].device)
        targets = outputs["path_logits"].new_tensor([item[1] for item in labeled_paths])
        path_weight_tensor = targets.new_tensor([path_pos_weight])
        losses.append(path_weight * F.binary_cross_entropy_with_logits(
            outputs["path_logits"].index_select(0, indexes), targets,
            pos_weight=path_weight_tensor,
        ))
    if not losses:
        raise ValueError("Training requires a reviewed APK label or at least one reviewed path label")
    return sum(losses)


@torch.no_grad() if torch is not None else (lambda function: function)
def predict_analysis(model, analysis, encoder, threshold=0.5, device=None):
    """Return an auditable APK verdict and the exact scored candidate routes."""
    _require_torch()
    device = device or next(model.parameters()).device
    encoded = encoder.encode(analysis)
    model.eval()
    outputs = model(encoded)
    graph_probability = float(torch.sigmoid(outputs["graph_logits"]).item())
    final_probability = float(torch.sigmoid(outputs["final_logits"]).item())
    path_probabilities = torch.sigmoid(outputs["path_logits"]).detach().cpu().tolist()
    # Top-K is explanation-only. It is computed after the model has produced
    # its score and is not used to build the graph or fusion representation.
    node_scores = outputs["graph_node_scores"]
    node_attention = outputs["graph_node_attention"]
    top_k = max(1, min(node_scores.size(0), max(16, math.ceil(node_scores.size(0) * 0.20))))
    top_indices_tensor = torch.topk(node_scores, k=top_k, dim=0).indices
    top_indices = top_indices_tensor.detach().cpu().tolist()
    top_scores = node_scores.index_select(0, top_indices_tensor).detach().cpu().tolist()
    top_attention = node_attention.index_select(0, top_indices_tensor).detach().cpu().tolist()
    topk_nodes = []
    for index, score, attention in zip(top_indices, top_scores, top_attention):
        name = (encoded.get("node_display_names", encoded["node_names"])[index]
                if index < len(encoded["node_names"])
                else "unknown")
        topk_nodes.append({
            "node": name,
            "node_type": "graph_node",
            "attention_score": float(attention),
            "raw_score": float(score),
            "selection_reason": "learned_top_k_attention",
        })
    # Resolve the type without requiring the behavior subgraph to contain all
    # graph nodes (compact/legacy reports may omit it).
    behavior_nodes = {
        item.get("id"): item.get("entity_type")
        for item in ((analysis.get("behavior_subgraph") or {}).get("nodes", [])
                     if isinstance(analysis.get("behavior_subgraph"), dict) else [])
        if isinstance(item, dict)
    }
    for item in topk_nodes:
        item["node_type"] = behavior_nodes.get(item["node"], "graph_node")
    scored_paths = []
    malicious_paths = []
    for index, (path, probability) in enumerate(zip(encoded["path_records"], path_probabilities)):
        path_valid, path_validity_reason = validate_candidate_path(path)
        evidence_score, evidence_reasons = score_path_evidence(path)
        evidence_probability = evidence_score / 100.0
        boundary_evidence = path.get("boundary_evidence")
        data_flow = path.get("data_flow")
        evidence_available = bool(
            (isinstance(boundary_evidence, dict) and boundary_evidence)
            or (isinstance(data_flow, dict) and data_flow)
        )
        if evidence_available:
            combined_probability = (
                0.25 * float(probability) +
                0.75 * evidence_probability
            )
        else:
            # Missing evidence is unknown, not benign. Let the learned model
            # decide instead of forcing the combined score toward zero.
            combined_probability = float(probability)
        sink_semantics_record = path.get("sink_semantics", {}) or sink_semantics(path.get("sink", {}) or {}) or {}
        boundary_evidence = boundary_evidence or {}
        data_leaves_app = boundary_evidence.get("data_leaves_app")
        data_leaves_device = boundary_evidence.get("data_leaves_device")
        if data_leaves_app is None:
            data_leaves_app, _inferred_channel = classify_sink_boundary(path.get("sink", {}) or {})
        if data_leaves_device is None:
            data_leaves_device, _ = classify_sink_device_egress(path.get("sink", {}) or {})
        if (combined_probability >= 0.85 and evidence_score >= 60
                and sink_semantics_record.get("role") not in {"connection_setup", "callback_or_result"}):
            presentation_confidence = "high"
        elif combined_probability >= 0.65 or evidence_score >= 45:
            presentation_confidence = "medium"
        else:
            presentation_confidence = "low"
        egress_tier = boundary_evidence.get("egress_tier")
        if egress_tier not in {"high", "medium", "low"}:
            egress_tier = (
                "high" if data_leaves_device is True else
                "medium" if data_leaves_app is True and
                (path.get("data_flow", {}) or {}).get("data_flow_supported") is True
                and (path.get("sink_semantics", {}) or {}).get("confidence") != "low" else
                "low"
            )
        threshold_crossed = bool(path_valid and combined_probability >= threshold)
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
            # A barely-threshold candidate is a review item, not a malicious
            # path. This prevents weak model output from being presented as a
            # confirmed finding while preserving the raw probability.
            # Lower-priority app-boundary paths require independent learned
            # support; high-confidence device egress can be selected from
            # strong static evidence alone.
            "malicious": bool(
                threshold_crossed
                and presentation_confidence != "low"
                and (
                    egress_tier == "high"
                    or (
                        egress_tier == "medium"
                        and float(probability) >= 0.95
                        and combined_probability >= 0.85
                    )
                )
            ),
            "nodes": list(path.get("nodes", [])),
            "source": path.get("source", {}),
            "sink": path.get("sink", {}),
            "network_endpoints": (path.get("data_flow", {}) or {}).get(
                "network_endpoints", {"urls": [], "ip_addresses": []}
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
        scored_paths.append(record)
        if record["malicious"]:
            malicious_paths.append(record)
    all_candidate_count = len(analysis.get("candidate_paths", []) or [])
    has_explicit_detection_set = "detection_paths" in analysis
    if encoded["path_records"]:
        path_status = "candidate_paths_scored"
    elif has_explicit_detection_set and all_candidate_count:
        path_status = "review_only_candidates"
    elif encoded["graph_quality"] in {"full_unified_graph", "reconstructed_unified_graph"}:
        path_status = "no_candidate_path"
    else:
        path_status = "analysis_incomplete"
    # Calibrate the APK-level score against independently computed route
    # evidence. The graph head is useful for triage, but must not override a
    # contradictory source/sink assessment (for example, a benign keyboard
    # app with clipboard and input APIs). New reports carry an explicit
    # detection set; when it is empty, broad candidates still provide a weak
    # evidence ceiling instead of being treated as confirmed malware paths.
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
        if isinstance(boundary, dict) and boundary or isinstance(flow, dict) and flow:
            evidence_present = True
        evidence_scores.append(score_path_evidence(candidate)[0])
    evidence_prior = max(evidence_scores, default=0) / 100.0
    raw_final_probability = final_probability
    if evidence_present:
        final_probability = 0.50 * raw_final_probability + 0.50 * evidence_prior
    final_confidence = (
        "high" if final_probability >= 0.85 else
        "medium" if final_probability >= 0.65 else "low"
    )
    final_threshold_crossed = bool(final_probability >= threshold)
    verdict = (
        "malicious" if final_threshold_crossed and final_confidence != "low" else
        "needs_review" if final_threshold_crossed else "not_malicious"
    )
    return {
        "verdict": verdict,
        "probability": final_probability,
        "raw_final_probability": raw_final_probability,
        "evidence_probability": evidence_prior,
        "evidence_status": (
            "confirmed_route_evidence" if evidence_prior >= 0.80 else
            "weak_route_evidence" if evidence_present else "evidence_unavailable"
        ),
        "presentation_confidence": final_confidence,
        "threshold_crossed": final_threshold_crossed,
        "threshold": float(threshold),
        "graph_malware_probability": graph_probability,
        "candidate_path_count": all_candidate_count or len(scored_paths),
        "detection_path_count": len(scored_paths),
        "review_candidate_path_count": max(0, all_candidate_count - len(scored_paths)),
        "path_status": path_status,
        "malicious_paths": malicious_paths,
        "path_scores": scored_paths,
        "analysis_quality": encoded["graph_quality"],
        "candidate_graph": encoded["candidate_graph"],
        "source_sink_graph": encoded["source_sink_graph"],
        "top_k_nodes": topk_nodes,
        "input": encoded.get("analysis_input"),
    }


def save_checkpoint(path, model, encoder, optimizer=None, epoch=None, metadata=None):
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
    checkpoint = torch.load(path, map_location=device, weights_only=False)
    encoder = AnalysisFeatureEncoder.from_dict(checkpoint["encoder"])
    model = GraphPathClassifier(encoder, **checkpoint.get("model_config", {}))
    model.load_state_dict(checkpoint["model_state_dict"])
    model.to(device)
    model.eval()
    return model, encoder, checkpoint


def load_analysis(path):
    with Path(path).open(encoding="utf-8") as stream:
        return json.load(stream)
