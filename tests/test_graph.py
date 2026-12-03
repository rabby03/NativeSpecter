from nativespecter.graph import build_call_graph, candidate_source_sink_paths, minimal_source_sink_paths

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


def test_all_api_boundary_directions_are_supported():
    cases = [
        ("java_source", "java_sink", "java_api_to_java_api"),
        ("java_source", "native_sink", "java_api_to_native_or_legacy"),
        ("native_source", "native_sink", "native_or_legacy_to_native_or_legacy"),
        ("native_source", "java_sink", "native_or_legacy_to_java_api"),
    ]
    for source, sink, boundary in cases:
        graph = build_call_graph(
            [{"name": source}, {"name": "bridge"}, {"name": sink}],
            [{"caller": source, "callee": "bridge"}, {"caller": "bridge", "callee": sink}],
        )
        findings = [
            {"kind": "source", "symbol": source, "api": source, "api_type": "java_api" if source.startswith("java") else "native_or_legacy", "api_domain": "java_api" if source.startswith("java") else "native_or_legacy"},
            {"kind": "sink", "symbol": sink, "api": sink, "api_type": "java_api" if sink.startswith("java") else "native_or_legacy", "api_domain": "java_api" if sink.startswith("java") else "native_or_legacy"},
        ]
        paths = candidate_source_sink_paths(graph, findings)
        assert paths and paths[0]["boundary"] == boundary


def test_realistic_caller_to_callee_graph_finds_sibling_source_sink():
    graph = build_call_graph(
        [{"name": "caller"}, {"name": "java_source"}, {"name": "native_sink"}],
        [
            {"caller": "caller", "callee": "java_source"},
            {"caller": "caller", "callee": "native_sink"},
        ],
    )
    findings = [
        {"kind": "source", "symbol": "java_source", "api": "java_source", "api_type": "java_api", "api_domain": "java_api"},
        {"kind": "sink", "symbol": "native_sink", "api": "native_sink", "api_type": "native_or_legacy", "api_domain": "native_or_legacy"},
    ]
    paths = candidate_source_sink_paths(graph, findings)
    assert paths
    assert paths[0]["nodes"] == ["java_source", "caller", "native_sink"]


def test_minimal_source_sink_paths_deduplicates_routes():
    paths = [
        {"source": {"symbol": "source"}, "sink": {"symbol": "sink"}, "nodes": ["source", "a", "b", "sink"]},
        {"source": {"symbol": "source"}, "sink": {"symbol": "sink"}, "nodes": ["source", "context", "sink"]},
        {"source": {"symbol": "source2"}, "sink": {"symbol": "sink"}, "nodes": ["source2", "sink"]},
    ]
    result = minimal_source_sink_paths(paths)
    assert len(result) == 2
    assert result[0]["nodes"] == ["source", "context", "sink"]
    assert result[1]["nodes"] == ["source2", "sink"]
