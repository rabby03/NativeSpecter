import json

from nativespecter.evidence import (
    classify_sink_boundary, enrich_paths,
    score_path_evidence, sink_semantics,
)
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


def test_intent_put_extra_is_internal_staging_not_network_egress():
    assert classify_sink_boundary({
        "api": "Java_Stalkerware_LocationSharing",
        "symbol": "Landroid/content/Intent;->putExtra(Ljava/lang/String; I)Landroid/content/Intent;",
        "boundary": "network_output",
    }) == (False, "internal")


def test_connect_symbol_overrides_broad_network_family_label():
    assert classify_sink_boundary({
        "api": "Java_InformationStealer_JavaNetworkOutput",
        "symbol": "java.net.HttpURLConnection.connect",
        "boundary": "network_output",
    }) == (False, "network_connection")


def test_location_setup_and_billing_control_are_not_network_egress():
    for sink in (
        {
            "api": "Java_Stalkerware_LocationSharing",
            "symbol": "FusedLocationProviderClient.requestLocationUpdates",
            "boundary": "network_output",
        },
        {
            "api": "Java_TollFraud_NetworkOutput",
            "symbol": "BillingClient.launchBillingFlow",
            "boundary": "network_output",
        },
    ):
        assert classify_sink_boundary(sink) == (False, "internal")


def test_builders_callbacks_and_payload_staging_are_not_egress():
    for symbol in (
        "okhttp3.OkHttpClient.newCall",
        "retrofit2.Retrofit.Builder.baseUrl",
        "okhttp3.WebSocketListener.onMessage",
        "UploadTask.TaskSnapshot",
    ):
        assert classify_sink_boundary({
            "api": "Java_ThirdParty_NetworkOutput",
            "symbol": symbol,
            "boundary": "network_output",
        }) == (False, "internal")
    assert classify_sink_boundary({
        "api": "Java_Stalkerware_CloudStorageUpload",
        "symbol": "S3Client.putObject",
        "boundary": "network_output",
    }) == (True, "network_output")


def test_network_payload_scores_above_internal_intent_staging():
    network = {
        "source": {"category": "credential_input"},
        "sink": {"api": "send", "boundary": "network_output", "taint_parameter": "buf"},
    }
    staged = {
        "source": {"category": "credential_input"},
        "sink": {"api": "Intent.putExtra", "boundary": "internal", "taint_parameter": "extra"},
    }
    assert score_path_evidence(network)[0] > score_path_evidence(staged)[0]


def test_catalog_taint_parameter_is_not_proof_of_propagation():
    without_flow = {
        "source": {"category": "credential_input"},
        "sink": {"api": "send", "boundary": "network_output", "taint_parameter": "buf"},
    }
    with_flow = {
        **without_flow,
        "data_flow": {"data_flow_candidate": True, "sink_argument": "buf"},
    }
    assert score_path_evidence(with_flow)[0] > score_path_evidence(without_flow)[0]


def test_operation_identifiers_override_family_labels():
    assert sink_semantics({
        "api": "Java_HttpURLConnection_output",
        "symbol": "java.net.HttpURLConnection.connect",
        "boundary": "network_output",
    })["id"] == "network_connection_setup"
    assert sink_semantics({
        "api": "Java_Stalkerware_LocationSharing",
        "symbol": "Intent.putExtra",
        "boundary": "network_output",
    })["id"] == "intent_extra_staging"
    assert sink_semantics({
        "api": "Java_ThirdParty_NetworkOutput",
        "symbol": "WebSocketListener.onMessage",
        "boundary": "network_output",
    })["id"] == "inbound_or_collection_callback"


def test_setup_and_callback_scores_are_bounded_below_egress():
    for symbol in ("URLConnection.connect", "SSL_connect", "WebSocketListener.onMessage"):
        path = {
            "source": {"category": "credential_input"},
            "sink": {"symbol": symbol, "boundary": "network_output"},
        }
        score, reasons = score_path_evidence(path)
        assert score <= 10
        assert any(reason.startswith("non_egress_role:") for reason in reasons)


def test_component_delivery_requires_target_context():
    result = enrich_paths([{
        "nodes": ["source", "sendBroadcast"],
        "source": {"api": "Java_Clipboard_read"},
        "sink": {
            "api": "Java_Context_sendBroadcast",
            "symbol": "Context.sendBroadcast",
            "boundary": "broadcast_output",
        },
    }], manifest={"permissions": [], "components": [{"name": "internal.Receiver", "exported": False}]})
    assert result[0]["sink_semantics"]["role"] == "external_component_delivery"
    assert result[0]["boundary_evidence"]["data_leaves_app"] == "unknown"
    assert result[0]["boundary_evidence"]["boundary_state"] == "capability_only"


def test_binder_and_share_operations_are_not_confirmed_external_targets():
    for api, symbol, boundary in (
        ("binder_transaction", "binder_transaction", "ipc_output"),
        ("Java_ShareSheet_send_data", "Intent.ACTION_SEND", "external_share"),
    ):
        result = enrich_paths([{
            "nodes": ["source", "sink"],
            "source": {"api": "Java_Clipboard_read"},
            "sink": {"api": api, "symbol": symbol, "boundary": boundary},
        }])
        assert result[0]["boundary_evidence"]["data_leaves_app"] == "unknown"
        assert result[0]["boundary_evidence"]["boundary_state"] == "capability_only"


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
