from nativespecter.advanced_static import infer_points_to, propagate_static_candidates, resolve_icc, resolve_intent_extras, resolve_lifecycle, resolve_reflection_and_loading, resolve_native_operations, resolve_android_context
from nativespecter.ir import build_unified_ir


def test_unified_ir_contains_blocks_and_operation_kinds():
    result = build_unified_ir(
        [{"name": "Lx/A;->run(I)V", "language": "java"}],
        [],
        {"Lx/A;->run(I)V": {"instructions": [
            "const/4 v0, 0", "if-eqz v0, :done", "return-void"
        ]}},
    )
    function = result["functions"][0]
    assert result["schema_version"] == "1.0"
    assert len(function["basic_blocks"]) == 2
    assert function["parameters"][0]["type"] == "I"


def test_points_to_tracks_allocations_fields_arrays_and_native_registers():
    result = infer_points_to(
        {"Lx/A;->run()V": {"instructions": [
            "new-instance v0, Lx/X;", "move-object v1, v0",
            "iget-object v2, v1, field", "aput-object v2, v1",
        ]}},
        [{"name": "native", "language": "native", "instructions": ["mov x0, x1"]}],
    )
    assert result["allocations"]
    assert result["field_accesses"]
    assert result["array_accesses"]
    assert result["native_register_aliases"]


def test_points_to_propagates_objects_across_call_graph():
    evidence = {
        "Lx/A;->caller()V": {"instructions": [
            "new-instance v0, Lx/Token;", "invoke-virtual {v0}, Lx/A;->callee(Lx/Token;)Lx/Token;",
            "move-result-object v1", "return-object v1",
        ]},
        "Lx/A;->callee(Lx/Token;)Lx/Token;": {"instructions": [
            "move-object v0, p0", "return-object v0",
        ]},
    }
    result = infer_points_to(
        evidence,
        [{"name": name, "language": "java"} for name in evidence],
        [{"caller": "Lx/A;->caller()V", "callee": "Lx/A;->callee(Lx/Token;)Lx/Token;"}],
    )
    allocation = next(iter(result["allocations"]))["abstract_object"]
    assert allocation in result["parameter_points_to"]["Lx/A;->callee(Lx/Token;)Lx/Token;:p0"]
    assert allocation in result["return_points_to"]["Lx/A;->callee(Lx/Token;)Lx/Token;"]


def test_object_sensitive_fields_and_arrays_keep_values_separate():
    result = infer_points_to({"Lx/A;->run()V": {"instructions": [
        "new-instance v0, Lx/First;", "new-instance v1, Lx/Second;",
        "new-instance v2, Lx/Value;", "iput-object v2, v0, token",
        "iget-object v3, v0, token", "iget-object v4, v1, token",
        "aput-object v2, v0, v5", "aget-object v6, v0, v5",
    ]}}, [])
    first = next(key for key in result["heap_objects"] if ":Lx/First;" in key)
    second = next(key for key in result["heap_objects"] if ":Lx/Second;" in key)
    value = next(key for key in result["heap_objects"] if ":Lx/Value;" in key)
    assert value in result["object_fields"][f"{first}:token"]
    assert f"{second}:token" not in result["object_fields"]
    assert any(key.startswith(f"{first}[") and value in values
               for key, values in result["array_elements"].items())


def test_candidate_flow_propagates_through_register_field_and_sink_argument():
    result = propagate_static_candidates(
        [{"source": {"symbol": "source"}, "sink": {"symbol": "sink"},
          "nodes": ["source", "wrapper", "sink"]}],
        {"resolved_aliases": 2},
        {
            "source": {"instructions": ["move-object v0, p0", "return-object v0"]},
            "wrapper": {"instructions": ["move-object v1, v0", "iput-object v1, v2, data"]},
            "sink": {"instructions": ["invoke-virtual {v1}, send"]},
        },
    )
    flow = result[0]["data_flow"]
    assert flow["flow_status"] == "propagated_candidate"
    assert flow["evidence_level"] == "operation_trace"
    assert flow["sink_arguments"] == ["v1"]


def test_icc_resolution_matches_broadcast_action_and_extra():
    result = resolve_icc(
        {"components": [{"type": "receiver", "name": "R", "intent_actions": ["ACTION_X"]}]},
        {"icc": {"operations": [{"method": "Lx/A;->send()V", "role": "broadcast_send"}]}},
        {"Lx/A;->send()V": {"instructions": [
            'setAction "ACTION_X"', 'putExtra "credential"'
        ]}},
    )
    operation = result["operations"][0]
    assert operation["component_candidates"]
    assert operation["extra_keys"] == ["credential"]


def test_icc_resolution_handles_explicit_components_categories_and_atypical_links():
    result = resolve_icc(
        {"components": [{"type": "activity", "name": "com.acme.Target",
                         "intent_actions": ["ACTION_X"], "intent_categories": ["CATEGORY_DEFAULT"],
                         "exported": True, "permission": None}]},
        {"icc": {"operations": [{"method": "Lx/A;->send()V", "role": "activity_launch"}]}},
        {"Lx/A;->send()V": {"instructions": [
            'setComponent "com.acme.Target"', 'addCategory "CATEGORY_DEFAULT"',
            'putExtra "credential" "value"', 'Binder.transact'
        ]}},
    )
    operation = result["operations"][0]
    assert operation["resolution"] == "explicit_component"
    assert operation["component_candidates"][0]["exported_reachable"] is True
    assert operation["extra_values"] == [{"key": "credential", "value": "value"}]
    assert "binder_transaction" in operation["atypical_links"]


def test_intent_extras_propagate_between_methods():
    result = resolve_intent_extras(
        {"Lx/A;->write()V": {"instructions": ['putExtra "credential" v0']},
         "Lx/A;->read()V": {"instructions": ['getStringExtra "credential"']}},
        [{"caller": "Lx/A;->write()V", "callee": "Lx/A;->read()V"}],
    )
    assert result["statistics"]["flows"] == 1
    assert result["flows"][0]["key"] == "credential"


def test_lifecycle_builds_component_entry_points_and_transitions():
    result = resolve_lifecycle(
        {"lifecycle": {"callbacks": [
            {"method": "Lcom/acme/Main;->onCreate()V", "role": "component_initialization"},
            {"method": "Lcom/acme/Main;->onStart()V", "role": "component_start"},
        ]}},
        {"components": [{"type": "activity", "name": "com.acme.Main", "exported": True}]},
    )
    assert result["statistics"]["resolved"] == 2
    assert result["entry_points"][0]["component"] == "com.acme.Main"
    assert result["transitions"][0]["from_role"] == "component_initialization"


def test_reflection_resolves_literal_class_and_method_target():
    result = resolve_reflection_and_loading(
        {"Lx/A;->load()V": {"instructions": [
            'Class.forName "com.acme.Target"', 'getDeclaredMethod "run"', 'Method.invoke'
        ]}},
        [{"name": "Lcom/acme/Target;->run()V", "language": "java"}],
    )
    use = result["reflection"]["uses"][0]
    assert use["resolved"] is True
    assert use["target_candidates"] == ["Lcom/acme/Target;->run()V"]


def test_dynamic_loading_resolves_library_literal_and_dlsym_symbol():
    result = resolve_reflection_and_loading(
        {"Lx/A;->load()V": {"instructions": [
            'System.loadLibrary "foo"', 'dlsym "native_entry"'
        ]}},
        [{"name": "native:arm64:libfoo.so:native_entry", "language": "native"},
         {"name": "native_entry", "language": "native"}],
    )
    use = result["dynamic_loading"]["uses"][0]
    assert "libfoo.so" in use["normalized_libraries"]
    assert use["target_candidates"]
    assert "native_entry" in use["symbol_candidates"]


def test_native_operations_classify_symbols_instructions_and_indirect_calls():
    result = resolve_native_operations(
        [{"name": "fn", "language": "native", "instructions": [
            "bl read", "bl connect", "blr x8"
        ]}],
        {"imports": ["read"], "exports": []},
    )
    assert any(item["operation"] == "read" and item["evidence"] == "elf_symbol" for item in result["operations"])
    assert any(item["operation"] == "connect" and item["channel"] == "network" for item in result["operations"])
    assert result["unresolved"][0]["reason"] == "indirect_native_call"


def test_android_context_maps_methods_permissions_and_external_entries():
    result = resolve_android_context(
        {"package": "com.acme", "permissions": ["android.permission.INTERNET"],
         "components": [{"type": "activity", "name": "com.acme.Main", "exported": True},
                        {"type": "service", "name": "com.acme.Worker", "permission": "android.permission.INTERNET"}]},
        [{"name": "Lcom/acme/Main;->onCreate()V", "language": "java"},
         {"name": "Lcom/acme/Other;->run()V", "language": "java"}],
        {"lifecycle": {"callbacks": [{"method": "Lcom/acme/Main;->onCreate()V", "role": "component_initialization"}]}},
    )
    assert result["statistics"]["resolved_methods"] == 1
    assert result["statistics"]["external_entry_points"] == 1
    assert result["permission_checks"][0]["declared"] is True
