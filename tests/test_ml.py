import json
from pathlib import Path

import pytest

from nativespecter.ml import AnalysisFeatureEncoder, GraphPathClassifier, predict_analysis


def _sample():
    return json.loads(Path("examples/sample_analysis.json").read_text(encoding="utf-8"))


def test_encoder_uses_existing_graph_and_candidate_paths():
    analysis = _sample()
    encoder = AnalysisFeatureEncoder().fit([analysis])
    encoded = encoder.encode(analysis)

    assert encoded["graph_quality"] == "reconstructed_unified_graph"
    assert encoded["node_names"]
    assert len(encoded["path_records"]) == 1
    assert encoded["path_node_indices"][0].tolist() == [
        encoded["node_names"].index("read"),
        encoded["node_names"].index("send_payload"),
        encoded["node_names"].index("send"),
    ]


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


@pytest.mark.skipif(__import__("importlib.util").util.find_spec("torch") is None,
                    reason="PyTorch is optional")
def test_model_scores_exact_routes_and_handles_zero_paths():
    analysis = _sample()
    zero_paths = dict(analysis)
    zero_paths["candidate_paths"] = []
    zero_paths["unified_graph"] = {
        "nodes": [{"id": "read", "language": "native"},
                  {"id": "send", "language": "native"}],
        "edges": [{"caller": "read", "callee": "send", "kind": "call"}],
    }
    encoder = AnalysisFeatureEncoder().fit([analysis, zero_paths])
    model = GraphPathClassifier(encoder, hidden_size=32, graph_layers=1)

    prediction = predict_analysis(model, analysis, encoder)
    zero_prediction = predict_analysis(model, zero_paths, encoder)

    assert prediction["candidate_path_count"] == 1
    assert prediction["path_scores"][0]["nodes"] == ["read", "send_payload", "send"]
    assert zero_prediction["candidate_path_count"] == 0
    assert zero_prediction["path_status"] == "no_candidate_path"
    assert zero_prediction["malicious_paths"] == []
