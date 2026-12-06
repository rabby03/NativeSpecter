import json

from nativespecter.report_outputs import write_extended_outputs


def test_boundary_outputs_count_channels_without_free_variable(tmp_path):
    result = {
        "input": "sample.apk",
        "backend": "test",
        "findings": [{
            "kind": "sink",
            "api": "Java_Context_sendBroadcast",
            "symbol": "Context.sendBroadcast",
            "category": "test",
            "boundary": "broadcast_output",
        }],
        "candidate_paths": [],
        "advanced_static": {},
        "static_features": {},
        "statistics": {},
        "errors": [],
    }

    write_extended_outputs(result, tmp_path)
    boundary_path = tmp_path / "modular" / "findings" / "external_boundaries.json"
    data = json.loads(boundary_path.read_text(encoding="utf-8"))
    assert data["channel_counts"] == {"exported_broadcast_or_component": 1}
