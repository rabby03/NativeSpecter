from nativespecter.graph import build_call_graph, build_unified_graph, candidate_source_sink_paths


def test_unified_graph_preserves_languages_and_classifies_jni_boundaries():
    result = build_unified_graph(
        [
            {"name": "Lx/A;->run()V", "language": "java", "api_type": "java_code"},
            {"name": "libfoo.so:Java_x_A_run", "language": "native", "api_type": "native_or_legacy"},
        ],
        [{"caller": "Lx/A;->run()V", "callee": "libfoo.so:Java_x_A_run",
          "kind": "jni_bridge", "direction": "java_to_native", "confidence": "high"}],
    )
    assert result["kind"] == "unified_java_native_semantic_graph"
    assert result["statistics"]["language_counts"] == {"java": 1, "native": 1}
    assert result["statistics"]["boundary_edge_count"] == 1
    assert result["boundary_edges"][0]["direction"] == "java_to_native"

def test_candidate_path():
    functions = [{"name": "camera_read"}, {"name": "wrapper"}, {"name": "send"}]
    edges = [
        {"caller": "camera_read", "callee": "wrapper"},
        {"caller": "wrapper", "callee": "send"},
    ]
    findings = [
        {"kind": "source", "symbol": "camera_read"},
        {"kind": "sink", "symbol": "send", "api": "send", "category": "network_output"},
    ]
    graph = build_call_graph(functions, edges)
    paths = candidate_source_sink_paths(graph, findings)
    assert len(paths) == 1
    assert paths[0]["nodes"] == ["camera_read", "wrapper", "send"]
    assert paths[0]["data_flow_supported"] is True


def test_data_source_filter_removes_control_only_sources():
    functions = [{"name": "clock_gettime"}, {"name": "read"}, {"name": "send"}]
    edges = [
        {"caller": "clock_gettime", "callee": "send"},
        {"caller": "read", "callee": "send"},
    ]
    findings = [
        {"kind": "source", "symbol": "clock_gettime", "api": "clock_gettime",
         "category": "timing_context", "description": "Reads timing state"},
        {"kind": "source", "symbol": "read", "api": "read",
         "category": "generic_input", "description": "Reads bytes"},
        {"kind": "sink", "symbol": "send", "api": "send",
         "category": "network_output"},
    ]
    graph = build_call_graph(functions, edges)
    paths = candidate_source_sink_paths(
        graph, findings, require_data_exit=True, require_data_source=True,
    )
    assert [path["source"]["symbol"] for path in paths] == ["read"]


def test_boundary_filter_excludes_private_persistence_from_exit_candidates():
    functions = [{"name": "camera_read"}, {"name": "wrapper"}, {"name": "write_file"}]
    edges = [
        {"caller": "wrapper", "callee": "camera_read"},
        {"caller": "wrapper", "callee": "write_file"},
    ]
    findings = [
        {"kind": "source", "symbol": "camera_read", "api": "camera_read"},
        {"kind": "sink", "symbol": "write_file", "api": "Java_FileOutputStream_write",
         "category": "java_file_persistence", "boundary": "private_file"},
    ]
    paths = candidate_source_sink_paths(
        build_call_graph(functions, edges), findings,
        require_data_exit=True, require_data_source=True, require_data_sink=True,
    )
    assert paths == []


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

