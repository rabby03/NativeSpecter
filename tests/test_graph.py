from nativespecter.graph import build_call_graph, candidate_source_sink_paths

def test_candidate_path():
    functions = [{"name": "camera_read"}, {"name": "wrapper"}, {"name": "send"}]
    edges = [
        {"caller": "camera_read", "callee": "wrapper"},
        {"caller": "wrapper", "callee": "send"},
    ]
    findings = [
        {"kind": "source", "symbol": "camera_read"},
        {"kind": "sink", "symbol": "send"},
    ]
    graph = build_call_graph(functions, edges)
    paths = candidate_source_sink_paths(graph, findings)
    assert len(paths) == 1
    assert paths[0]["nodes"] == ["camera_read", "wrapper", "send"]
    assert paths[0]["data_flow_proven"] is False
