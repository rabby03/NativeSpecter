import json
from pathlib import Path

from nativespecter.explain import build_explanation_prompt


def test_explanation_prompt_contains_exact_route_and_no_path_state():
    analysis = json.loads(Path("examples/sample_analysis.json").read_text(encoding="utf-8"))
    prediction = {
        "verdict": "suspicious",
        "probability": 0.8,
        "graph_malware_probability": 0.7,
        "candidate_path_count": 0,
        "path_status": "no_candidate_path",
        "malicious_paths": [],
    }
    prompt = build_explanation_prompt(analysis, prediction)
    assert "no exact malicious path was localized" in prompt
    assert '"path_status": "no_candidate_path"' in prompt


def test_explanation_prompt_serializes_scored_route():
    analysis = {"manifest": {"permissions": ["android.permission.INTERNET"]}}
    prediction = {
        "verdict": "malicious",
        "candidate_path_count": 1,
        "path_status": "candidate_paths_scored",
        "malicious_paths": [{
            "path_id": "path_1",
            "malicious_probability": 0.9,
            "nodes": ["source", "jni", "send"],
            "source": {"api": "read", "category": "credential_input"},
            "sink": {"api": "send", "category": "network_output"},
            "boundary": "java_api_to_native_or_legacy",
            "boundary_evidence": {"channel": "network_output", "data_leaves_app": True},
            "data_flow": {"flow_status": "propagated_candidate"},
        }],
    }
    prompt = build_explanation_prompt(analysis, prediction)
    assert "source" in prompt and "jni" in prompt and "send" in prompt
    assert "credential_input" in prompt
