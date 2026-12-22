from nativespecter.evidence import (
    classify_execution_capability, enrich_paths, score_execution_capability,
    score_path_evidence,
)


def test_execution_capability_is_separate_from_exfiltration_score():
    path = {
        "nodes": ["remote.download", "dlopen"],
        "source": {"symbol": "remote.download", "category": "remote_content_input"},
        "sink": {
            "symbol": "dlopen", "api": "dlopen",
            "category": "dynamic_code_loading", "boundary": "code_execution",
            "confidence": "high",
        },
        "data_flow": {"data_flow_supported": True},
    }
    evidence = score_execution_capability(path)
    assert evidence["score"] == 85
    assert evidence["controlled_input"] is True
    assert evidence["execution_input_flow"] is True
    assert score_path_evidence(path)[0] == 0


def test_execution_api_alone_is_capability_not_remote_code_proof():
    evidence = classify_execution_capability({
        "api": "Java_System_loadLibrary",
        "symbol": "System.loadLibrary",
        "category": "java_dynamic_code_loading",
        "boundary": "code_execution",
        "confidence": "high",
    })
    assert evidence["present"] is True
    assert evidence["score"] == 45


def test_normal_network_upload_has_no_execution_capability():
    result = enrich_paths([{
        "nodes": ["camera.read", "send"],
        "source": {"symbol": "camera.read", "category": "camera_input"},
        "sink": {"symbol": "send", "category": "network_output", "boundary": "network_output"},
    }])[0]
    assert result["execution_evidence"]["present"] is False
