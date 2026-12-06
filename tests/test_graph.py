from nativespecter.graph import build_call_graph, build_unified_graph, candidate_source_sink_paths, minimal_source_sink_paths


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


def test_data_sink_filter_keeps_local_persistence_without_external_boundary():
    functions = [{"name": "camera_read"}, {"name": "wrapper"}, {"name": "write_file"}]
    edges = [
        {"caller": "wrapper", "callee": "camera_read"},
        {"caller": "wrapper", "callee": "write_file"},
    ]
    findings = [
        {"kind": "source", "symbol": "camera_read", "api": "camera_read"},
        {"kind": "sink", "symbol": "write_file", "api": "Java_FileOutputStream_write",
         "category": "java_file_persistence"},
    ]
    graph = build_call_graph(functions, edges)
    paths = candidate_source_sink_paths(
        graph, findings, require_data_source=True, require_data_sink=True,
    )
    assert len(paths) == 1
    assert paths[0]["nodes"] == ["camera_read", "wrapper", "write_file"]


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


def test_minimal_paths_collapse_api_overloads():
    result = minimal_source_sink_paths([
        {"source": {"api": "Camera.read", "symbol": "Camera.read()"},
         "sink": {"api": "Socket.send", "symbol": "Socket.send(byte[])"},
         "nodes": ["s", "long", "k"]},
        {"source": {"api": "Camera.read", "symbol": "Camera.read(int)"},
         "sink": {"api": "Socket.send", "symbol": "Socket.send(byte[], int)"},
         "nodes": ["s", "k"]},
    ])
    assert len(result) == 1
    assert result[0]["nodes"] == ["s", "k"]
    assert result[0]["path_id"].startswith("path_0000_Camera.read_to_Socket.send")


def test_default_path_search_has_no_hop_cutoff():
    # The source is a callee of the shared caller.  The logical route then
    # follows a long caller-to-callee chain to the sink.  This is deliberately
    # longer than the old 12-hop default.
    functions = [{"name": "source"}, {"name": "sink"}]
    edges = [{"caller": "context", "callee": "source"}]
    previous = "context"
    for index in range(13):
        current = f"method_{index}"
        edges.append({"caller": previous, "callee": current})
        previous = current
    edges.append({"caller": previous, "callee": "sink"})
    graph = build_call_graph(functions + [{"name": edge["caller"]} for edge in edges], edges)
    findings = [
        {"kind": "source", "symbol": "source", "api": "source"},
        {"kind": "sink", "symbol": "sink", "api": "send", "category": "network_output"},
    ]

    paths = candidate_source_sink_paths(graph, findings, max_paths=None)

    assert len(paths) == 1
    assert paths[0]["nodes"][0] == "source"
    assert paths[0]["nodes"][-1] == "sink"
    assert len(paths[0]["nodes"]) - 1 > 12


def test_default_search_selects_shortest_route_deterministically():
    functions = [{"name": name} for name in
                 ("source", "short", "short_tail", "long", "long_a", "long_b", "sink")]
    edges = [
        {"caller": "short", "callee": "source"},
        {"caller": "short", "callee": "short_tail"},
        {"caller": "short_tail", "callee": "sink"},
        {"caller": "long", "callee": "source"},
        {"caller": "long", "callee": "long_a"},
        {"caller": "long_a", "callee": "long_b"},
        {"caller": "long_b", "callee": "sink"},
    ]
    findings = [
        {"kind": "source", "symbol": "source", "api": "source"},
        {"kind": "sink", "symbol": "sink", "api": "send", "category": "network_output"},
    ]

    paths = candidate_source_sink_paths(
        build_call_graph(functions, edges), findings, max_paths=None,
    )

    assert len(paths) == 1
    assert paths[0]["nodes"] == ["source", "short", "short_tail", "sink"]
