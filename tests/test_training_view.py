import json

import pytest

from nativespecter.ml import AnalysisFeatureEncoder
from nativespecter.training_view import compact_training_analysis


def _path():
    return {
        "path_id": "p1",
        "nodes": ["src", "sink"],
        "source": {
            "id": "src",
            "name": "src",
            "symbol": "src",
            "function": "src",
            "category": "credential",
            "behavior_category": "credential_input",
            "api_domain": "device",
            "description": "reads credentials",
            "taint_parameter": "value",
            "catalog_match": {"unused": True},
            "evidence": ["unused"],
        },
        "sink": {
            "id": "sink",
            "name": "sink",
            "symbol": "send",
            "function": "send",
            "api": "send",
            "category": "network_output",
            "behavior_category": "egress",
            "api_domain": "network",
            "description": "sends data",
            "boundary": "network_output",
            "confidence": "high",
            "taint_parameter": "buf",
            "target_exported": True,
            "catalog_match": {"unused": True},
            "evidence": ["unused"],
        },
        "boundary": "network_output",
        "data_flow": {
            "data_flow_supported": True,
            "confidence": "high",
            "network_endpoints": {"urls": ["https://example.invalid"]},
        },
        "boundary_evidence": {
            "channel": "network_output",
            "data_leaves_app": True,
            "data_leaves_device": True,
        },
        "sink_semantics": {
            "id": "network_upload",
            "role": "external_delivery",
            "confidence": "high",
            "channel": "network_output",
        },
        "alias_analysis": {"jni_boundary_count": 1, "unused": True},
        "route_exact": 1,
        "edge_ambiguity_count": 0,
        "path_label": 1,
        "execution_evidence": {"present": True},
        "persistence_evidence": {"present": True},
        "reachability": {"depth": 2},
        "unused": True,
    }


def _analysis():
    path = _path()
    candidate = _path()
    candidate["path_id"] = "p2"
    candidate["nodes"] = ["src", "sink"]

    return {
        "schema_version": "0.3",
        "input": "/data/app.apk",
        "sample_label": 1.0,
        "dataset_class": "malicious",
        "dataset_path": "/data/app.apk",
        "training_sample": True,
        "behavior_subgraph": {
            "kind": "behavior_heterogeneous_subgraph",
            "schema_version": "unused",
            "statistics": {"node_count": 99},
            "nodes": [
                {
                    "id": "src",
                    "name": "src",
                    "entity_type": "function",
                    "language": "java",
                    "api_type": "catalog",
                    "is_external": False,
                    "api_library": "lib",
                    "marker_groups": ["unused"],
                    "roles": ["source"],
                    "category": "unused",
                    "protection_level": "unused",
                    "exported": True,
                },
                {
                    "id": "sink",
                    "name": "sink",
                    "entity_type": "java_method",
                    "language": "java",
                    "is_external": True,
                    "api_library": "network",
                    "container": "libnetwork",
                    "operation": "unused",
                },
            ],
            "edges": [
                {
                    "caller": "src",
                    "callee": "sink",
                    "kind": "call",
                    "direction": "java_to_java",
                    "resolution": "resolved",
                    "relation": "unused",
                    "confidence": "unused",
                },
            ],
        },
        "candidate_graph": {
            "kind": "unused",
            "schema_version": "unused",
            "roots": ["src"],
            "sink_nodes": ["sink"],
            "statistics": {
                "node_count": 2,
                "edge_count": 1,
                "sink_count": 1,
                "branch_count": 1,
                "shared_node_count": 0,
                "unused": 5,
            },
            "nodes": [
                {"id": "src", "name": "src", "path_ids": ["p1"]},
                {"id": "sink", "name": "sink", "path_ids": ["p1"]},
            ],
            "edges": [
                {
                    "caller": "src",
                    "callee": "sink",
                    "kind": "candidate_route",
                    "direction": "forward",
                    "resolution": "static",
                    "path_ids": ["p1"],
                },
            ],
        },
        "source_sink_graph": {
            "kind": "unused",
            "schema_version": "unused",
            "statistics": {"trees": 1},
            "trees": [
                {
                    "kind": "unused",
                    "source": "src",
                    "paths": [{"large": "unused"}],
                    "sink_leaves": ["sink"],
                },
                {
                    "kind": "unused",
                    "source": "other",
                    "statistics": {
                        "node_count": 3,
                        "edge_count": 2,
                        "sink_count": 1,
                        "branch_count": 1,
                        "shared_node_count": 0,
                        "unused": 1,
                    },
                },
            ],
        },
        "permissions": ["android.permission.INTERNET"],
        "components": [
            {"type": "activity", "name": "MainActivity", "exported": True},
        ],
        "findings": [
            {
                "symbol": "src",
                "kind": "source",
                "category": "credential",
                "api_library": "lib",
                "severity": "unused",
                "message": "unused",
            },
            {
                "symbol": "sink",
                "kind": "sink",
                "category": "network_output",
                "api_library": "network",
            },
        ],
        "detection_paths": [path],
        "candidate_paths": [path, candidate],
        "unified_graph": {
            "nodes": [{"id": "unused"}],
            "edges": [],
        },
        "statistics": {"unused": True},
        "functions": [{"unused": True}],
        "edges": [{"unused": True}],
    }


def test_compact_training_analysis_drops_unused_fields():
    compact = compact_training_analysis(_analysis())

    assert set(compact) == {
        "schema_version",
        "input",
        "sample_label",
        "behavior_subgraph",
        "candidate_graph",
        "source_sink_graph",
        "permissions",
        "components",
        "findings",
        "candidate_paths",
        "detection_paths",
    }

    behavior_graph = compact["behavior_subgraph"]
    assert set(behavior_graph) == {"nodes", "edges", "edge_encoding"}
    assert behavior_graph["edge_encoding"] == "node_index"
    assert "marker_groups" not in behavior_graph["nodes"][0]
    # The repeated identity is stored once.
    assert "name" not in behavior_graph["nodes"][0]
    # Edges are [source_index, target_index, kind, direction, resolution].
    assert behavior_graph["edges"] == [
        [0, 1, "call", "java_to_java", "resolved"],
    ]

    candidate_graph = compact["candidate_graph"]
    assert set(candidate_graph) == {
        "nodes",
        "edges",
        "edge_encoding",
        "statistics",
    }
    assert candidate_graph["edge_encoding"] == "node_index"
    assert "path_ids" not in candidate_graph["nodes"][0]
    assert candidate_graph["edges"] == [
        [0, 1, "candidate_route", "forward", "static"],
    ]
    assert candidate_graph["statistics"] == {
        "node_count": 2,
        "edge_count": 1,
        "sink_count": 1,
        "branch_count": 1,
        "shared_node_count": 0,
    }

    # Only the source (and any statistics) is needed from source/sink trees.
    assert compact["source_sink_graph"] == {
        "trees": [
            {"source": "src"},
            {
                "source": "other",
                "statistics": {
                    "node_count": 3,
                    "edge_count": 2,
                    "sink_count": 1,
                    "branch_count": 1,
                    "shared_node_count": 0,
                },
            },
        ]
    }

    assert set(compact["findings"][0]) == {
        "symbol",
        "kind",
        "category",
        "api_library",
    }

    detection = compact["detection_paths"][0]
    assert "execution_evidence" not in detection
    assert "persistence_evidence" not in detection
    assert "reachability" not in detection
    assert "unused" not in detection
    assert "catalog_match" not in detection["source"]
    assert "catalog_match" not in detection["sink"]

    # Repeated endpoint identities and report-only text are removed.
    assert detection["source"]["symbol"] == "src"
    assert "function" not in detection["source"]
    assert "description" not in detection["source"]
    assert detection["sink"]["symbol"] == "send"
    assert "function" not in detection["sink"]

    # Only the evidence keys consumed by the encoder/validator are retained.
    assert detection["data_flow"] == {
        "data_flow_supported": True,
        "confidence": "high",
        "network_endpoints": {"urls": ["https://example.invalid"]},
    }
    assert detection["boundary_evidence"] == {
        "channel": "network_output",
        "data_leaves_app": True,
        "data_leaves_device": True,
    }
    assert detection["sink_semantics"] == {
        "id": "network_upload",
        "role": "external_delivery",
        "confidence": "high",
        "channel": "network_output",
    }
    assert detection["alias_analysis"] == {"jni_boundary_count": 1}

    # Candidate paths are identity-only when detection paths exist.
    assert compact["candidate_paths"] == [
        {"path_id": "p1", "nodes": ["src", "sink"]},
        {"path_id": "p2", "nodes": ["src", "sink"]},
    ]

    # The view must still serialize like the on-disk cache.
    json.dumps(compact)


def test_compaction_is_idempotent():
    compact = compact_training_analysis(_analysis())

    # Training caches are written as analysis.json and may be recompacted when
    # they are reused, so the view must not change on a second pass.
    assert compact_training_analysis(compact) == compact


def test_path_annotation_label_is_retained():
    analysis = _analysis()
    analysis["detection_paths"] = [
        {
            "path_id": "p1",
            "nodes": ["src", "sink"],
            "annotation": {"path_label": 1},
        },
    ]
    analysis["candidate_paths"] = []

    compact = compact_training_analysis(analysis)

    assert compact["detection_paths"][0]["annotation"] == {"path_label": 1}


def test_compacted_analysis_encodes_identically():
    pytest.importorskip("torch")

    analysis = _analysis()
    compact = compact_training_analysis(analysis)

    encoder = AnalysisFeatureEncoder().fit([analysis])

    full = encoder.encode(analysis)
    reduced = encoder.encode(compact)

    # These outputs intentionally carry the persisted graph views and the
    # original path records, so they are not expected to match byte-for-byte.
    skipped = {
        "candidate_graph",
        "source_sink_graph",
        "path_records",
    }

    for key in set(full) - skipped:
        expected = full[key]
        actual = reduced[key]

        if hasattr(expected, "shape"):
            assert expected.equal(actual), key
        elif (
            isinstance(expected, list)
            and expected
            and hasattr(expected[0], "shape")
        ):
            assert len(expected) == len(actual), key
            assert all(
                left.equal(right)
                for left, right in zip(expected, actual)
            ), key
        else:
            assert expected == actual, key
