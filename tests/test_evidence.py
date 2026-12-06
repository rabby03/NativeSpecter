from nativespecter.evidence import (classify_source_data, enrich_paths,
                                     label_template, remove_empty_defaults)


def test_source_classifier_keeps_real_data_inputs():
    assert classify_source_data({
        "api": "Native_CameraFrames",
        "category": "native_camera_frame_input",
        "description": "Reads camera frames",
    }) == (True, "data_producer_or_input")


def test_source_classifier_rejects_entrypoints_and_copy_helpers():
    assert classify_source_data({
        "api": "JNI_Spyware_NativeEntryPoint",
        "symbol": "libstealer.so:JNI_OnLoad",
        "category": "spyware_native_entry_bridge",
    }) == (False, "non_data_api")
    assert classify_source_data({
        "api": "Native_SmsSurveillance_PduInput",
        "symbol": "libstealer.so:memcpy",
        "category": "sms_surveillance_native_pdu_source",
    }) == (False, "non_data_api")


def test_enrichment_marks_static_candidate_flow_supported():
    paths = [{
        "nodes": ["source", "context", "sink"],
        "source": {"symbol": "source", "api": "InputConnection.getTextAfterCursor", "api_domain": "java_api"},
        "sink": {"symbol": "sink", "api": "FileOutputStream.write", "taint_parameter": "data"},
    }]
    result = enrich_paths(
        paths,
        {"context": {"strings": ["key.txt"], "urls": [], "instructions": []}},
        {"permissions": ["BIND_INPUT_METHOD"], "components": []},
    )
    assert result[0]["data_flow"]["data_flow_supported"] is True
    assert result[0]["data_flow"]["flow_status"] == "static_candidate"
    assert result[0]["data_flow"]["evidence_level"] == "heuristic"
    assert "staging or external transmission" in result[0]["data_flow"]["evidence_reason"]
    assert result[0]["data_flow"]["potential_exfiltration"] is False
    assert result[0]["data_flow"]["potential_staging"] is True
    assert result[0]["data_flow"]["sink_argument"] is None
    assert result[0]["data_flow"]["catalog_taint_parameter"] == "data"
    assert "key.txt" in result[0]["sink_evidence"]["file_names"]
    assert result[0]["boundary_evidence"]["data_leaves_app"] is False


def test_enrichment_uses_sink_category_for_native_network_output():
    paths = [{
        "nodes": ["source", "sink"],
        "source": {"symbol": "source", "api": "Native_Keylogger_EvdevInput"},
        "sink": {
            "symbol": "send",
            "api": "Native_Keylogger_NetworkOutput",
            "category": "keylogger_native_to_native_exfiltration",
        },
    }]
    result = enrich_paths(paths, {}, {"permissions": [], "components": []})
    assert result[0]["boundary_evidence"] == {
        "data_leaves_app": True,
        "channel": "network_output",
        "boundary_state": "confirmed_operation",
        "external_components": [],
    }


def test_connection_setup_is_not_counted_as_data_egress():
    paths = [{
        "nodes": ["source", "connect"],
        "source": {"api": "Native_Spyware_NetworkInput"},
        "sink": {
            "api": "connect",
            "category": "network_connection",
            "boundary": "network_connection",
        },
    }]
    result = enrich_paths(paths, {}, {"permissions": [], "components": []})
    assert result[0]["boundary_evidence"]["data_leaves_app"] == "unknown"
    assert result[0]["boundary_evidence"]["channel"] == "network_connection"


def test_label_template_has_no_placeholder_path_labels():
    labels = label_template([{"source": {"symbol": "s"}, "sink": {"symbol": "k"}}])
    assert "labels" not in labels
    assert labels["sample_label"] == "unlabeled"


def test_label_template_accepts_training_label():
    labels = label_template(
        [{"source": {"symbol": "s"}, "sink": {"symbol": "k"}}],
        "malicious",
    )
    assert labels["training_sample"] is True
    assert labels["sample_label"] == "malicious"
    assert "labels" not in labels


def test_label_template_accepts_class_and_family():
    labels = label_template(
        [{"source": {"symbol": "s"}, "sink": {"symbol": "k"}}],
        "malicious",
        "spyware",
        "credential-theft",
    )
    assert labels["sample_class"] == "spyware"
    assert labels["sample_family"] == "credential-theft"
    assert "labels" not in labels


def test_class_or_family_marks_sample_as_user_supplied():
    labels = label_template([], sample_family="credential-theft")
    assert labels["training_sample"] is True
    assert labels["label_source"] == "user_supplied_cli"


def test_remove_empty_defaults_removes_requested_status_fields():
    result = remove_empty_defaults({
        "sample_label": None,
        "training_sample": False,
        "empty": [],
        "external_component_count": 0,
        "kept": "value",
    })
    assert result == {
        "kept": "value",
    }
