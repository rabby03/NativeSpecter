import json
from pathlib import Path

import pytest

from nativespecter.ml import (
    AnalysisFeatureEncoder,
    GraphPathClassifier,
    _model_paths,
    predict_analysis,
)


def _sample():
    return json.loads(Path("examples/sample_analysis.json").read_text(encoding="utf-8"))


def test_cached_encoding_reuses_graph_bundle_and_invalidates_explicitly():
    analysis = _sample()
    analysis["unified_graph"] = {
        "nodes": [
            {"id": "source", "language": "native"},
            {"id": "sink", "language": "native"},
        ],
        "edges": [{"caller": "source", "callee": "sink", "kind": "call"}],
    }
    encoder = AnalysisFeatureEncoder().fit([analysis])

    first = encoder.encode_cached(analysis)
    second = encoder.encode_cached(analysis)

    assert first is second
    assert encoder.cache_info()["misses"] == 1
    assert encoder.cache_info()["hits"] == 1
    assert first["node_names"] == second["node_names"]
    assert first["edge_index"].equal(second["edge_index"])
    assert len(first["path_node_indices"]) == len(second["path_node_indices"])

    # In-place edits are supported through the documented invalidation hook;
    # stale graph tensors must never survive a graph change.
    analysis["unified_graph"]["nodes"].append({"id": "new_node"})
    encoder.clear_cache()
    refreshed = encoder.encode_cached(analysis)
    assert refreshed is not first
    assert "new_node" in refreshed["node_names"]


def test_model_paths_merge_detection_and_candidate_routes():
    analysis = {
        "detection_paths": [
            {
                "path_id": "detected",
                "nodes": ["source", "sink"],
                "source": {"symbol": "source"},
            }
        ],
        "candidate_paths": [
            {"path_id": "detected", "nodes": ["source", "sink"]},
            {"path_id": "review", "nodes": ["source", "other_sink"]},
        ],
    }

    paths = _model_paths(analysis)

    assert [path["path_id"] for path in paths] == ["detected", "review"]
    # The detection record wins so the encoder keeps its evidence metadata.
    assert paths[0]["source"] == {"symbol": "source"}
    assert "source" not in paths[1]


def test_detection_output_preserves_native_library_qualifier():
    analysis = {
        "input": "sample.apk",
        "unified_graph": {
            "nodes": [{"id": "libnative.so:decrypt", "language": "native"}],
            "edges": [],
        },
        "candidate_paths": [],
    }
    encoder = AnalysisFeatureEncoder().fit([analysis])
    encoded = encoder.encode(analysis)

    assert encoded["node_names"] == ["decrypt"]
    assert encoded["node_display_names"] == ["libnative.so:decrypt"]

    if __import__("importlib.util").util.find_spec("torch") is not None:
        model = GraphPathClassifier(encoder, hidden_size=16, graph_layers=1)
        prediction = predict_analysis(model, analysis, encoder)
        assert prediction["top_k_nodes"][0]["node"] == "libnative.so:decrypt"

