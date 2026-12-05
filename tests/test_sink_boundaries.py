import json

from nativespecter.evidence import classify_sink_boundary, enrich_paths
from nativespecter.inventory import load_inventory


def test_explicit_network_output_is_external():
    assert classify_sink_boundary({"boundary": "network_output"}) == (True, "network_output")


def test_catalog_network_output_name_is_external_without_boundary():
    assert classify_sink_boundary({
        "api": "Native_CredentialStealer_NetworkOutput",
        "category": "credential_stealer_native_to_native_exfiltration",
    }) == (True, "network_output")


def test_connect_is_not_data_egress():
    assert classify_sink_boundary({"api": "connect", "boundary": "network_connection"}) == (
        False, "network_connection"
    )


def test_non_network_external_share_is_external():
    assert classify_sink_boundary({
        "api": "Java_ShareSheet_send_data",
        "category": "adware_external_share",
    }) == (True, "ipc_or_component")


def test_inventory_contains_feasible_network_sinks():
    with open("nativespecter/data/sinks.json", encoding="utf-8") as stream:
        sinks = json.load(stream)
    assert any(classify_sink_boundary(sink)[0] for sink in sinks)


def test_inventory_normalizes_only_semantic_sink_boundaries():
    sinks = {sink["api"]: sink for sink in load_inventory("sinks")}
    assert sinks["Java_AdNetwork_request"]["boundary"] == "network_output"
    assert sinks["Java_Context_sendBroadcast"]["boundary"] == "broadcast_output"
    assert sinks["Java_Spyware_SmsSend"]["boundary"] == "telephony_output"
    assert sinks["Java_FileOutputStream_write"]["boundary"] == "private_file"
    assert sinks["Java_WebView_load_ad_content"]["boundary"] == "network_input"
    assert all(sink.get("boundary") for sink in sinks.values())

    with open("nativespecter/data/sinks.json", encoding="utf-8") as stream:
        catalog = json.load(stream)
    assert all(sink.get("boundary") for sink in catalog)


def test_path_keeps_sink_boundary_metadata():
    result = enrich_paths([{
        "nodes": ["source", "sink"],
        "source": {"symbol": "source"},
        "sink": {"symbol": "sink", "api": "send", "boundary": "network_output"},
    }])
    assert result[0]["boundary_evidence"]["data_leaves_app"] is True
    assert result[0]["sink_evidence"]["data_leaves_app"] is True
