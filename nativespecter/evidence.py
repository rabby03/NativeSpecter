"""Evidence enrichment for source-to-sink reports.

This module records static evidence and deliberately does not claim taint
proof when only a call-graph route is available.
"""

import re
from functools import lru_cache

from .evidence_rules import (
    BROADCAST_OUTPUT_MARKERS, CALLBACK_MARKERS, CLIPBOARD_OUTPUT_MARKERS,
    COMPONENT_DELIVERY_MARKERS, COMPONENT_OUTPUT_MARKERS, CONTROL_MARKERS, DATA_MARKERS,
    EXTERNAL_SHARE_MARKERS, INTERNAL_STAGING_MARKERS, NETWORK_OUTPUT_MARKERS,
    NON_EGRESS_OPERATION_MARKERS, NOTIFICATION_OUTPUT_MARKERS,
    PERIPHERAL_OUTPUT_MARKERS, SOURCE_CONTROL_CATEGORIES, SOURCE_DATA_MARKERS,
    SOURCE_ENTRY_MARKERS, SOURCE_NON_DATA_APIS, STORAGE_OUTPUT_MARKERS,
    STRONG_DATA_MARKERS, TELEPHONY_OUTPUT_MARKERS, EXECUTION_CATEGORY_MARKERS,
    EXECUTION_OPERATION_MARKERS, REMOTE_INPUT_MARKERS,
    PERSISTENCE_CATEGORY_MARKERS, PERSISTENCE_OPERATION_MARKERS,
    PERSISTENCE_CONTEXT_MARKERS,
)


URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)
STRING_RE = re.compile(r"\"([^\"]{1,300})\"")
IP_RE = re.compile(
    r"(?<![\w.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\w.])"
)


def extract_ip_addresses(text):
    """Return valid IPv4 literals found in static method text."""
    values = []
    for value in IP_RE.findall(str(text or "")):
        if value not in values:
            values.append(value)
    return sorted(values)


def _semantic_text(item, keys):
    """Build small normalized text for cheap catalog classification."""
    return " ".join(str(item.get(key, "")) for key in keys).lower().replace(
        "-", "_"
    ).replace(" ", "_")


def classify_source_data(source):
    """Return whether a source can plausibly provide data to a route.

    Source inventories intentionally include lifecycle, bridge, metadata, and
    implementation helpers.  A catalog match alone is therefore too broad
    for candidate paths.  This classifier keeps real input/read/receive/data
    producers while removing entry points, generic memory-copy helpers, and
    process/timing control signals.  It is a semantic pre-filter, not proof
    that bytes flow through the call graph.
    """
    text = _semantic_text(source, (
        "api", "symbol", "category", "api_domain", "description",
        "taint_parameter",
    ))
    api = str(source.get("api") or "").lower().replace("-", "_")
    symbol = str(source.get("symbol") or "").lower().replace("-", "_")
    category = str(source.get("category") or "").lower().replace("-", "_")

    # These APIs can be present around a data path, but do not themselves
    # produce application data.  Match the API leaf so ABI/JNI prefixes do not
    # change the result (for example libfoo.so:memcpy).
    api_leaf = api.rsplit(".", 1)[-1].rsplit("/", 1)[-1]
    symbol_leaf = symbol.rsplit(":", 1)[-1].rsplit("->", 1)[-1]
    if api_leaf in SOURCE_NON_DATA_APIS or symbol_leaf in SOURCE_NON_DATA_APIS:
        return False, "non_data_api"
    if any(marker in symbol for marker in SOURCE_ENTRY_MARKERS):
        return False, "native_entrypoint"
    if any(marker in category for marker in SOURCE_CONTROL_CATEGORIES):
        return False, "control_or_entry_source"

    if any(marker in text for marker in SOURCE_DATA_MARKERS):
        return True, "data_producer_or_input"
    return False, "no_data_source_semantics"


@lru_cache(maxsize=None)
def _operation_pattern(marker):
    return re.compile(rf"(?<![a-z0-9_]){re.escape(marker)}(?=$|[^a-z0-9_])")


@lru_cache(maxsize=None)
def _semantic_pattern(marker):
    return re.compile(rf"(?<![a-z0-9]){re.escape(marker)}(?=$|[^a-z0-9])")


def _has_operation(operation, marker):
    """Match an operation leaf without matching a larger identifier."""
    return _operation_pattern(marker).search(operation) is not None


def _has_semantic_marker(text, marker):
    """Match a normalized category/description marker at component bounds."""
    return _semantic_pattern(marker).search(str(text or "").lower()) is not None


def sink_semantics(sink):
    """Return an auditable role for the *matched operation*.

    Inventory families describe capabilities, not observed behavior.  The
    operation-level role therefore wins over family/category text and is used
    by reports and scoring to keep setup, callbacks, staging, and egress
    distinct.
    """
    api = str(sink.get("api") or "").lower()
    symbol = str(sink.get("symbol") or "").lower()
    operation = f"{api} {symbol}"
    boundary = str(sink.get("boundary") or "").lower()

    if _has_operation(operation, "putextra") or _has_operation(operation, "putextras"):
        return {"id": "intent_extra_staging", "role": "internal_staging",
                "channel": "internal", "leaves_app": False,
                "data_bearing": True, "confidence": "high"}
    if _has_operation(operation, "pendingintent.send"):
        return {"id": "pending_intent_delivery", "role": "external_component_delivery",
                "channel": "exported_broadcast_or_component", "leaves_app": True,
                "data_bearing": True, "confidence": "medium"}
    if any(_has_operation(operation, marker) for marker in COMPONENT_DELIVERY_MARKERS):
        return {"id": "component_delivery", "role": "external_component_delivery",
                "channel": "exported_broadcast_or_component", "leaves_app": True,
                "data_bearing": True, "confidence": "medium"}
    if any(_has_operation(operation, marker) for marker in EXTERNAL_SHARE_MARKERS):
        return {"id": "external_share_or_message", "role": "external_delivery",
                "channel": "external_share", "leaves_app": True,
                "data_bearing": True, "confidence": "low"}
    if (boundary == "network_connection" or api in {"connect", "socket", "socket_connect"}
            or symbol.endswith(".connect") or "->connect(" in symbol
            or symbol in {"ssl_connect", "socket", "getaddrinfo"}):
        return {"id": "network_connection_setup", "role": "connection_setup",
                "channel": "network_connection", "leaves_app": False,
                "data_bearing": False, "confidence": "high"}
    if any(_has_operation(operation, marker) for marker in CALLBACK_MARKERS):
        return {"id": "inbound_or_collection_callback", "role": "callback_or_result",
                "channel": "internal", "leaves_app": False,
                "data_bearing": False, "confidence": "high"}
    if any(_has_operation(operation, marker) for marker in INTERNAL_STAGING_MARKERS):
        return {"id": "internal_builder_or_staging", "role": "internal_staging",
                "channel": "internal", "leaves_app": False,
                "data_bearing": False, "confidence": "high"}

    return None


def classify_sink_boundary(sink):
    """Classify whether a sink plausibly sends data outside the app.

    Catalog entries are intentionally broad, so this uses explicit boundary
    metadata first and then conservative API/category/description markers.
    A connection setup call is kept separate: opening a socket is not proof
    that payload data was sent.
    """
    text = " ".join(str(sink.get(key, "")) for key in (
        "api", "symbol", "category", "api_domain", "description", "boundary"
    )).lower().replace("-", "_").replace(" ", "_")
    boundary = str(sink.get("boundary") or "").lower()
    api = str(sink.get("api") or "").lower()
    symbol = str(sink.get("symbol") or "").lower()
    operation = f"{api} {symbol}"
    semantic = sink_semantics(sink)
    connection = (
        boundary == "network_connection"
        or api in {"connect", "socket", "socket_connect"}
        or symbol.endswith(".connect")
        or "->connect(" in symbol
        or symbol in {"ssl_connect", "socket", "getaddrinfo"}
    )
    # A family-level catalog match must not override the actual operation.
    # These methods prepare or stage data; they do not transmit the payload.
    if semantic:
        return semantic["leaves_app"], semantic["channel"]
    if any(marker in operation for marker in NON_EGRESS_OPERATION_MARKERS):
        return False, "internal"
    if "pendingintent.send" in operation:
        return True, "exported_broadcast_or_component"
    if connection:
        return False, "network_connection"
    # An explicit non-external boundary must override broad catalog words
    # such as ``output`` or ``exfiltration`` in a family description.
    if boundary in {
        "network_input", "network_control", "private_file", "shared_memory",
        "ipc_control", "clipboard_control", "telephony_control", "file_control",
        "process_persistence", "process_execution", "code_execution",
        "jni_bridge", "device_output", "device_control", "internal",
    }:
        return False, boundary
    explicit_channels = {
        "network_output": "network_output",
        "ipc_output": "ipc_or_binder",
        "broadcast_output": "exported_broadcast_or_component",
        "telephony_output": "telephony_or_messaging",
        "clipboard_output": "clipboard",
        "shared_storage": "shared_or_public_storage",
        "public_file": "shared_or_public_storage",
        "external_share": "external_share",
        "peripheral_output": "bluetooth_nfc_usb",
        "notification_output": "system_notification_or_log",
    }
    if boundary in explicit_channels:
        return True, explicit_channels[boundary]
    explicit = boundary == "network_output"
    if explicit or any(marker in text for marker in NETWORK_OUTPUT_MARKERS):
        return True, "network_output"

    # Other app/process or device boundaries.  These markers intentionally
    # require an output/send/share operation; merely mentioning a subsystem
    # (for example, Bluetooth control or a private SQLite write) is not enough.
    if any(marker in text for marker in TELEPHONY_OUTPUT_MARKERS):
        return True, "telephony_or_messaging"
    if any(marker in text for marker in BROADCAST_OUTPUT_MARKERS):
        return True, "exported_broadcast_or_component"
    if any(marker in text for marker in COMPONENT_OUTPUT_MARKERS):
        return True, "ipc_or_component"
    if any(marker in text for marker in CLIPBOARD_OUTPUT_MARKERS):
        return True, "clipboard"
    if any(marker in text for marker in STORAGE_OUTPUT_MARKERS):
        return True, "shared_or_public_storage"
    if any(marker in text for marker in PERIPHERAL_OUTPUT_MARKERS):
        return True, "bluetooth_nfc_usb"
    if any(marker in text for marker in NOTIFICATION_OUTPUT_MARKERS):
        return True, "system_notification_or_log"
    return False, "unknown"


def classify_sink_device_egress(sink):
    """Return whether a sink explicitly carries data off the device.

    Leaving the app is not equivalent to leaving the device: IPC, exported
    components, shared storage, and clipboard transfers can all remain on the
    same device.  Only channels that represent a physical/network destination
    are treated as confirmed device egress.
    """
    leaves_app, channel = classify_sink_boundary(sink)
    if leaves_app is not True:
        return False, channel
    return channel in {
        "network_output", "telephony_or_messaging", "bluetooth_nfc_usb",
    }, channel


def classify_sink_data_flow(sink):
    """Classify whether a sink can carry, store, forward, or transmit data."""
    text = " ".join(str(sink.get(key, "")) for key in (
        "api", "symbol", "category", "api_domain", "description", "boundary"
    )).lower().replace("-", "_").replace(" ", "_")
    api = str(sink.get("api") or "").lower()
    semantic = sink_semantics(sink)

    if semantic:
        if semantic["id"] == "intent_extra_staging":
            return True, "medium", "Intent extras can carry data internally; external delivery requires a later component or transport."
        if semantic["data_bearing"]:
            return True, "low", "Operation can stage or deliver data, but this path does not prove transmission."
        return False, "low", "Operation is setup, control, or an inbound result rather than payload output."

    symbol = str(sink.get("symbol") or "").lower()
    if (str(sink.get("boundary") or "").lower() == "network_connection"
            or api in {"connect", "socket_connect", "socket"}
            or symbol.endswith(".connect")
            or "->connect(" in symbol
            or symbol in {"ssl_connect", "getaddrinfo"}):
        return False, "low", "Connection setup does not itself carry a payload."
    if "putextra" in f"{api} {symbol}" or "putextras" in f"{api} {symbol}":
        return True, "medium", "Intent extras can carry data internally; external delivery requires a later component or transport."
    if any(marker in f"{api} {symbol}" for marker in NON_EGRESS_OPERATION_MARKERS):
        return False, "low", "This operation observes, initializes, or controls a service rather than carrying a payload out."

    if any(marker in text for marker in CONTROL_MARKERS) and not any(marker in text for marker in STRONG_DATA_MARKERS):
        return False, "low", "Sink is control-only and is not classified as a data-bearing output."
    if any(marker in text for marker in DATA_MARKERS):
        return True, "medium", "Sensitive data reaches a sink capable of staging or external transmission"
    return False, "low", "Sink semantics do not identify a data-bearing output or staging operation."


def validate_candidate_path(path):
    """Return structural validity for a source-to-sink candidate route."""
    nodes = list(path.get("nodes", []) or [])
    source = path.get("source", {}) or {}
    sink = path.get("sink", {}) or {}
    source_symbol = source.get("symbol") or source.get("function")
    sink_symbol = sink.get("symbol") or sink.get("function")
    if len(nodes) < 2:
        return False, "route_has_no_transition"
    if source_symbol and sink_symbol and source_symbol == sink_symbol:
        return False, "source_and_sink_are_identical"
    if source_symbol and nodes[0] != source_symbol:
        return False, "route_source_endpoint_mismatch"
    if sink_symbol and nodes[-1] != sink_symbol:
        return False, "route_sink_endpoint_mismatch"
    return True, "valid_static_route"


def classify_path_role(path):
    """Classify a route as primary detection evidence or review-only evidence.

    Candidate generation is intentionally broad and is based on call-graph
    reachability.  It must not make local staging, clipboard delivery, or
    unresolved component capabilities first-class malware paths.  This helper
    keeps those routes available for analysts while reserving the primary set
    for a valid route with a credible external boundary.
    """
    valid, reason = validate_candidate_path(path)
    if not valid:
        return "review_only", f"invalid_route:{reason}"
    flow = path.get("data_flow", {}) or {}
    boundary = path.get("boundary_evidence", {}) or {}
    semantic = path.get("sink_semantics", {}) or {}
    leaves_device = boundary.get("data_leaves_device")
    leaves_app = boundary.get("data_leaves_app")
    channel = boundary.get("channel")
    flow_supported = flow.get("data_flow_supported") is True
    confidence = str(flow.get("confidence") or semantic.get("confidence") or "low")
    if leaves_device is True and flow_supported:
        return "primary_detection", "confirmed_device_egress_with_data_flow"
    if (
        leaves_app is True
        and flow_supported
        and confidence != "low"
        and channel in {
            "network_output", "telephony_or_messaging", "bluetooth_nfc_usb",
        }
        and semantic.get("role") not in {"connection_setup", "callback_or_result"}
    ):
        return "primary_detection", "credible_external_data_boundary"
    return "review_only", "boundary_or_data_flow_is_not_confirmed"


def score_path_evidence(path):
    """Score path evidence independently of the learned classifier.

    The score is intentionally auditable: it rewards a data-bearing source
    reaching a sink that can carry data outside the app, and does not treat a
    control-only or private sink as exfiltration.
    """
    path_valid, path_validity_reason = validate_candidate_path(path)
    if not path_valid:
        return 0, [f"invalid_route:{path_validity_reason}"]

    source = path.get("source", {}) or {}
    sink = path.get("sink", {}) or {}
    flow = path.get("data_flow", {}) or {}
    boundary = path.get("boundary_evidence", {}) or {}
    sink_semantic = path.get("sink_semantics", {}) or sink_semantics(sink) or {}
    score = 0
    reasons = []

    leaves_app = boundary.get("data_leaves_app")
    leaves_device = boundary.get("data_leaves_device")
    if leaves_device is None:
        leaves_device, _ = classify_sink_device_egress(sink)
    channel = boundary.get("channel")
    if leaves_app is None:
        if sink_semantic.get("role") in {"external_component_delivery", "external_delivery"}:
            leaves_app = "unknown"
            channel = sink_semantic.get("channel")
        else:
            leaves_app, channel = classify_sink_boundary(sink)
    flow_supported = flow.get("data_flow_supported")
    if flow_supported is None:
        flow_supported, _, _ = classify_sink_data_flow(sink)
    low_priority_boundary = channel in {
        "clipboard", "system_notification_or_log", "ipc_or_component",
        "exported_broadcast_or_component", "external_share",
        "shared_or_public_storage", "ipc_or_binder",
    }
    if leaves_device is True:
        score += 30
        reasons.append("confirmed_device_egress")
    elif leaves_app is True and flow.get("data_flow_supported") is True:
        score += 12 if low_priority_boundary else 30
        reasons.append(
            "app_boundary_data_transfer_review" if low_priority_boundary
            else "confirmed_external_boundary_candidate"
        )
    elif leaves_app is True:
        score += 8
        reasons.append("external_boundary_capability_only")
    elif leaves_app is False:
        score -= 15
        reasons.append("sink_stays_in_app")

    if flow_supported and leaves_device is True:
        score += 25
        reasons.append("data_bearing_device_egress")
    elif flow_supported and leaves_app is True:
        score += 10 if low_priority_boundary else 25
        reasons.append(
            "data_bearing_app_boundary_review" if low_priority_boundary
            else "data_bearing_external_sink"
        )
    elif flow_supported:
        score += 5 if leaves_app is False else 10
        reasons.append("internal_data_staging" if leaves_app is False else "uncertain_boundary_capability")

    if flow.get("potential_exfiltration") is True and flow_supported and leaves_device is True:
        score += 15
        reasons.append("potential_exfiltration")
    # A catalog parameter name is not an observed value.  Require an
    # operation-level argument/taint record before awarding propagation.
    observed_sink_argument = flow.get("sink_argument") or flow.get("sink_arguments")
    flow_reached_sink = any(flow.get(key) is True for key in (
        "tainted_sink", "byte_flow_detected",
    )) or bool(observed_sink_argument)
    if flow_reached_sink and observed_sink_argument:
        score += 10
        reasons.append("tainted_sink_parameter")

    # Use behavioral metadata only.  Catalog API identifiers may contain
    # analyst labels such as ``Spyware`` or ``Keylogger`` and must not become
    # evidence by themselves.
    source_text = " ".join(str(source.get(key, "")) for key in (
        "behavior_category", "category", "api_domain", "taint_parameter"
    )).lower()
    if any(marker in source_text for marker in (
        "clipboard", "contact", "sms", "message", "location", "microphone",
        "speech", "keylogger", "secure_device", "device_info", "credential",
    )):
        score += 10
        reasons.append("sensitive_source")

    channel_bonus = {
        "network_output": 25,
        "telephony_or_messaging": 20,
        "ipc_or_component": 15,
        "exported_broadcast_or_component": 15,
        "external_share": 15,
        "shared_or_public_storage": 10,
        "clipboard": 8,
        "bluetooth_nfc_usb": 12,
        "system_notification_or_log": 5,
    }
    if leaves_app is True and channel in channel_bonus:
        score += channel_bonus[channel]
        reasons.append(f"boundary:{channel}(+{channel_bonus[channel]})")
    elif channel in channel_bonus and leaves_app == "unknown":
        reasons.append(f"boundary:{channel}(unconfirmed)")
    if sink_semantic.get("role") in {"connection_setup", "callback_or_result"}:
        score = min(score, 10)
        reasons.append(f"non_egress_role:{sink_semantic['role']}")
    return max(0, min(100, score)), reasons


_EXECUTION_CAPABILITY_CACHE = {}
_PERSISTENCE_CAPABILITY_CACHE = {}


def _sink_field_key(sink, fields):
    try:
        key = tuple(sink.get(field) for field in fields)
        hash(key)
        return key
    except TypeError:
        return None


def classify_execution_capability(sink):
    """Classify a sink as a possible code/process execution operation.

    This is capability evidence only.  It deliberately does not enter the
    exfiltration score and does not imply that supplied code or commands are
    attacker-controlled.

    Depends only on the sink record, so results are memoized per sink:
    enrich_paths scores thousands of paths sharing a handful of sinks.
    A shallow copy is returned because callers update the result.
    """
    key = _sink_field_key(
        sink, ("api", "symbol", "category", "api_domain", "description", "boundary", "confidence"),
    )
    if key is not None:
        cached = _EXECUTION_CAPABILITY_CACHE.get(key)
        if cached is not None:
            return dict(cached)
    result = _classify_execution_capability_uncached(sink)
    if key is not None:
        if len(_EXECUTION_CAPABILITY_CACHE) >= 65536:
            _EXECUTION_CAPABILITY_CACHE.clear()
        _EXECUTION_CAPABILITY_CACHE[key] = result
        return dict(result)
    return result


def _classify_execution_capability_uncached(sink):
    text = " ".join(str(sink.get(key, "")) for key in (
        "api", "symbol", "category", "api_domain", "description", "boundary",
    )).lower().replace("-", "_").replace(" ", "_")
    category = str(sink.get("category") or "").lower().replace("-", "_")
    operation = " ".join(str(sink.get(key, "")) for key in ("api", "symbol")).lower()
    category_match = next((marker for marker in EXECUTION_CATEGORY_MARKERS
                           if _has_semantic_marker(category, marker)), None)
    operation_match = next((marker for marker in EXECUTION_OPERATION_MARKERS
                            if _has_operation(operation, marker)), None)
    if not category_match and not operation_match:
        return {
            "present": False, "score": 0, "tier": "none", "confidence": "none",
            "reasons": [],
        }
    process = any(marker in text for marker in (
        "process_execution", "runtime.exec", "processbuilder", "execve", "posix_spawn",
        "shellcommand", "remote_command",
    ))
    score = 40 if process else 35
    if str(sink.get("confidence") or "").lower() == "high":
        score += 10
    return {
        "present": True,
        "score": min(60, score),
        "tier": "process_or_code_execution",
        "confidence": str(sink.get("confidence") or "medium"),
        "operation": operation_match,
        "category": category_match,
        "reasons": [
            "execution_capability_catalog_match",
            "process_execution_operation" if process else "dynamic_code_operation",
        ],
    }


def score_execution_capability(path):
    """Score execution capability independently from exfiltration evidence."""
    sink = path.get("sink", {}) or {}
    evidence = classify_execution_capability(sink)
    if not evidence["present"]:
        return evidence
    source = path.get("source", {}) or {}
    source_text = " ".join(str(source.get(key, "")) for key in (
        "api", "symbol", "category", "api_domain", "description", "taint_parameter",
    )).lower().replace("-", "_").replace(" ", "_")
    route_text = " ".join(str(node) for node in path.get("nodes", [])).lower()
    controlled_input = any(_has_semantic_marker(
        f"{source_text} {route_text}", marker
    ) for marker in REMOTE_INPUT_MARKERS)
    flow = path.get("data_flow", {}) or {}
    reasons = list(evidence.get("reasons", []))
    score = evidence["score"]
    if controlled_input:
        score += 25
        reasons.append("remote_or_controlled_input_reaches_execution")
    if controlled_input and flow.get("data_flow_supported") is True:
        score += 15
        reasons.append("data_flow_supports_execution_input")
    evidence.update({
        "score": min(100, score),
        "controlled_input": controlled_input,
        "execution_input_flow": bool(controlled_input and flow.get("data_flow_supported") is True),
        "reasons": reasons,
    })
    return evidence


def classify_persistence_capability(sink):
    """Classify runtime persistence without treating local storage as persistence.

    Memoized per sink like classify_execution_capability above; a
    shallow copy is returned because callers update the result.
    """
    key = _sink_field_key(sink, ("api", "symbol", "category", "confidence"))
    if key is not None:
        cached = _PERSISTENCE_CAPABILITY_CACHE.get(key)
        if cached is not None:
            return dict(cached)
    result = _classify_persistence_capability_uncached(sink)
    if key is not None:
        if len(_PERSISTENCE_CAPABILITY_CACHE) >= 65536:
            _PERSISTENCE_CAPABILITY_CACHE.clear()
        _PERSISTENCE_CAPABILITY_CACHE[key] = result
        return dict(result)
    return result


def _classify_persistence_capability_uncached(sink):
    category = str(sink.get("category") or "").lower().replace("-", "_")
    operation = " ".join(str(sink.get(key, "")) for key in ("api", "symbol")).lower()
    category_match = next((marker for marker in PERSISTENCE_CATEGORY_MARKERS
                           if _has_semantic_marker(category, marker)), None)
    operation_match = next((marker for marker in PERSISTENCE_OPERATION_MARKERS
                            if _has_operation(operation, marker)
                            or _has_semantic_marker(operation, marker)), None)
    if not category_match and not operation_match:
        return {
            "present": False, "score": 0, "tier": "none", "confidence": "none",
            "reasons": [],
        }
    score = 35
    if str(sink.get("confidence") or "").lower() == "high":
        score += 10
    if category_match in {"boot_persistence", "scheduled_work", "persistent_service"} or operation_match:
        score += 10
    return {
        "present": True,
        "score": min(60, score),
        "tier": "runtime_persistence",
        "confidence": str(sink.get("confidence") or "medium"),
        "operation": operation_match,
        "category": category_match,
        "reasons": ["runtime_persistence_catalog_match"],
    }


def score_persistence_capability(path):
    """Score persistence independently from exfiltration and execution."""
    evidence = classify_persistence_capability(path.get("sink", {}) or {})
    if not evidence["present"]:
        return evidence
    source = path.get("source", {}) or {}
    source_text = " ".join(str(source.get(key, "")) for key in (
        "api", "symbol", "category", "api_domain", "description",
    )).lower().replace("-", "_").replace(" ", "_")
    route_text = " ".join(str(node) for node in path.get("nodes", [])).lower()
    contextual = any(_has_semantic_marker(f"{source_text} {route_text}", marker)
                     for marker in PERSISTENCE_CONTEXT_MARKERS)
    reasons = list(evidence["reasons"])
    score = evidence["score"]
    if contextual:
        score += 15
        reasons.append("persistence_context_in_route")
    if path.get("execution_evidence", {}).get("present") is True:
        score += 15
        reasons.append("execution_and_persistence_capabilities_cooccur")
    evidence.update({"score": min(100, score), "contextual": contextual,
                     "reasons": reasons})
    return evidence


def manifest_evidence(apk):
    """Extract permissions and component exposure from an Androguard APK."""
    permissions = sorted(apk.get_permissions() or [])
    components = []
    manifest_components = {}
    try:
        root = apk.get_android_manifest_xml()
        type_names = {"activity", "service", "receiver", "provider"}
        for element in root.iter():
            kind = str(element.tag).rsplit("}", 1)[-1]
            if kind not in type_names:
                continue
            attrs = {str(k).rsplit("}", 1)[-1]: v for k, v in element.attrib.items()}
            actions = []
            for child in element.iter():
                if str(child.tag).rsplit("}", 1)[-1] == "action":
                    child_attrs = {str(k).rsplit("}", 1)[-1]: v for k, v in child.attrib.items()}
                    if child_attrs.get("name"):
                        actions.append(child_attrs["name"])
            name = attrs.get("name")
            if name:
                manifest_components[(kind, name)] = {
                    "exported": (
                        str(attrs["exported"]).lower() == "true"
                        if "exported" in attrs else None
                    ),
                    "permission": attrs.get("permission"),
                    "intent_actions": sorted(set(actions)),
                }
    except Exception:
        pass
    getters = (
        ("activity", "get_activities"),
        ("service", "get_services"),
        ("receiver", "get_receivers"),
        ("provider", "get_providers"),
    )
    for kind, getter_name in getters:
        try:
            names = getattr(apk, getter_name)() or []
        except Exception:
            names = []
        for name in names:
            details = manifest_components.get((kind, name), {})
            components.append({
                "type": kind,
                "name": name,
                "exported": details.get("exported"),
                "permission": details.get("permission"),
                "intent_actions": details.get("intent_actions", []),
                "evidence": "manifest_component_declared",
            })
    return {"permissions": permissions, "components": components}


def _method_text(method):
    lines = []
    try:
        for instruction in method.get_instructions():
            lines.append(str(instruction))
    except Exception:
        pass
    return "\n".join(lines)


def collect_method_evidence(call_graph, include_instructions=False):
    """Collect compact method evidence, optionally retaining instructions.

    The model and normal analyzer only need the derived constants and network
    indicators.  Keeping the raw instruction list in the persistent Java
    cache needlessly expands large APK analyses, so it is opt-in.
    """
    evidence = {}
    for node in call_graph.nodes:
        try:
            name = f"{node.get_class_name()}->{node.get_name()}{node.get_descriptor()}"
        except Exception:
            continue
        text = _method_text(node)
        if not text:
            continue
        strings = sorted(set(STRING_RE.findall(text)))
        urls = sorted(set(URL_RE.findall(text)))
        ip_addresses = extract_ip_addresses(text)
        if not (strings or urls or ip_addresses or include_instructions):
            # Most methods carry none of this evidence.  Storing an
            # empty entry per method dominated memory on huge APKs
            # (CapCut: 1.5M methods -> OOM kill during this stage);
            # every consumer treats a missing entry like an empty one.
            continue
        entry = {
            "strings": strings,
            "urls": urls,
            "ip_addresses": ip_addresses,
        }
        if include_instructions:
            entry["instructions"] = text.splitlines()
        evidence[name] = entry
    return evidence


def _path_method_evidence(path, method_evidence):
    result = []
    for node in path.get("nodes", []):
        item = method_evidence.get(node)
        if item:
            result.append({"method": node, **item})
    return result


def enrich_paths(
    paths,
    method_evidence=None,
    manifest=None,
    include_method_evidence=True,
):
    """Attach source/sink evidence and conservative boundary assessment.

    ``method_evidence`` can contain the complete instruction stream for every
    Java method.  Keeping that stream on every path creates a large repeated
    payload for applications with many source/sink routes.  Callers that only
    need model/report features can disable the per-path copy while retaining
    the derived strings, URLs, and IP addresses used by sink evidence.
    """
    method_evidence = method_evidence or {}
    manifest = manifest or {"permissions": [], "components": []}
    # Loop-invariant: the exported components do not depend on the path.
    external_components = [
        c for c in manifest.get("components", [])
        if c.get("exported") is True
    ]
    # Sink classification and per-method evidence extraction depend only on
    # the sink record / method name, yet thousands of candidate paths share
    # a handful of distinct sinks and repeatedly revisit the same methods.
    # Cache both for the duration of this call; the cached classification
    # covers every sink field read by sink_semantics, classify_sink_boundary,
    # classify_sink_device_egress and classify_sink_data_flow below.
    sink_cache = {}
    node_evidence_cache = {}

    def sink_enrichment(sink):
        key = (
            sink.get("symbol"), sink.get("api"), sink.get("category"),
            sink.get("api_domain"), sink.get("api_library"),
            sink.get("library"), sink.get("boundary"),
            sink.get("description"), sink.get("taint_parameter"),
            sink.get("target_exported"), sink.get("target_component"),
            sink.get("component"), sink.get("target_class"),
        )
        try:
            cached = sink_cache.get(key)
        except TypeError:  # unhashable field value: fall through uncached
            cached = None
            key = None
        if cached is not None:
            return cached

        semantic = sink_semantics(sink) or {
            "id": "unclassified_sink", "role": "unknown_sink",
            "channel": None, "leaves_app": None, "data_bearing": None,
            "confidence": "low",
        }
        sink_text = " ".join(
            str(sink.get(field, ""))
            for field in ("api", "symbol", "api_domain", "api_library", "category", "boundary")
        ).lower()
        boundary_type = str(sink.get("boundary") or "").lower()
        file_sink = boundary_type == "private_file" or any(
            token in sink_text for token in ("file", "outputstream", "openfile", "local_staging", "persistence")
        )
        broadcast_sink = any(token in sink_text for token in ("broadcast", "component", "intent"))

        sink_symbol = str(sink.get("symbol") or "").lower()
        network_connection = (
            boundary_type == "network_connection"
            or sink.get("api") in {"connect", "socket", "socket_connect"}
            or sink_symbol.endswith(".connect")
            or "->connect(" in sink_symbol
            or sink_symbol in {"ssl_connect", "getaddrinfo"}
        )
        external_sink, external_channel = classify_sink_boundary(sink)
        leaves_device, _ = classify_sink_device_egress(sink)
        target_names = {
            str(sink.get(field)).lower()
            for field in ("target_component", "component", "target_class")
            if sink.get(field)
        }
        target_component_exported = any(
            str(component.get("name", "")).lower() in target_names
            for component in external_components
        )
        result = {
            "semantic": semantic,
            "file_sink": file_sink,
            "broadcast_sink": broadcast_sink,
            "network_connection": network_connection,
            "external_sink": external_sink,
            "external_channel": external_channel,
            "leaves_device": leaves_device,
            "target_component_exported": target_component_exported,
            "flow": classify_sink_data_flow(sink),
        }
        if key is not None:
            sink_cache[key] = result
        return result

    enriched = []
    for path in paths:
        item = dict(path)
        source = item.get("source", {})
        sink = item.get("sink", {})
        method_evidence_items = [] if not include_method_evidence else None
        strings_set = set()
        urls_set = set()
        ip_set = set()
        for node in item.get("nodes", []):
            ev_item = method_evidence.get(node)
            if not ev_item:
                continue
            extracted = node_evidence_cache.get(node)
            if extracted is None:
                extracted = (
                    tuple(ev_item["strings"]),
                    tuple(ev_item["urls"]),
                    tuple(ev_item.get("ip_addresses", [])),
                )
                node_evidence_cache[node] = extracted
            strings_set.update(extracted[0])
            urls_set.update(extracted[1])
            ip_set.update(extracted[2])
            if method_evidence_items is not None:
                method_evidence_items.append({"method": node, **ev_item})
        strings = sorted(strings_set)
        urls = sorted(urls_set)
        ip_addresses = sorted(ip_set)
        sink_category = str(sink.get("category") or sink.get("api", ""))
        enrichment = sink_enrichment(sink)
        # Shallow copy: callers may annotate the per-path semantic record.
        semantic = dict(enrichment["semantic"])
        file_sink = enrichment["file_sink"]
        broadcast_sink = enrichment["broadcast_sink"]
        network_connection = enrichment["network_connection"]
        external_sink = enrichment["external_sink"]
        external_channel = enrichment["external_channel"]
        leaves_device = enrichment["leaves_device"]
        target_component_exported = enrichment["target_component_exported"]
        # A connection/setup API is not itself evidence that payload data left
        # the process. Keep it distinguishable from a confirmed egress sink.
        if semantic["role"] == "connection_setup":
            leaves_app = "unknown"
            channel = "network_connection"
        elif semantic["role"] in {"internal_staging", "callback_or_result"}:
            leaves_app = False
            channel = semantic["channel"]
        elif semantic["role"] in {"external_component_delivery", "external_delivery"}:
            # PendingIntent/Intent delivery is only an external boundary when
            # the target is known to be exported. Otherwise it is an
            # unresolved component capability, not confirmed app exit.
            leaves_app = True if (
                sink.get("target_exported") is True or target_component_exported
            ) else "unknown" if semantic["role"] == "external_component_delivery" else "unknown"
            channel = semantic["channel"]
        elif external_sink:
            channel = external_channel
            if external_channel in {
                "exported_broadcast_or_component", "ipc_or_component",
            }:
                leaves_app = True if (
                    sink.get("target_exported") is True or target_component_exported
                ) else "unknown"
            else:
                leaves_app = True
        elif broadcast_sink:
            channel = "exported_broadcast_or_component"
            leaves_app = True if (
                sink.get("target_exported") is True or target_component_exported
            ) else "unknown" if external_components else "unknown"
        elif file_sink:
            leaves_app = False
            channel = "private_file_or_unknown_file_scope"
        else:
            leaves_app = "unknown"
            channel = "unknown"
        flow_supported, flow_confidence, flow_reason = enrichment["flow"]
        # App-boundary delivery is not automatically device egress. Clipboard,
        # notifications, and exported components remain lower-priority review
        # evidence unless the sink itself is a physical/device destination.
        egress_tier = (
            "high" if leaves_device is True else
            "medium" if leaves_app is True and flow_supported
            and semantic.get("confidence") != "low" else
            "low"
        )
        item["source_evidence"] = {
            "api": source.get("api"),
            "symbol": source.get("symbol"),
            "category": source.get("api_domain"),
            "confidence": "catalog_match",
            "catalog_match": source.get("catalog_match", {}),
        }
        item["sink_evidence"] = {
            "api": sink.get("api"),
            "symbol": sink.get("symbol"),
            "category": sink_category,
            "boundary": sink.get("boundary"),
            "data_leaves_app": leaves_app,
            "data_leaves_device": leaves_device,
            "file_names": [s for s in strings if "." in s or "/" in s],
            "urls": urls,
            "ip_addresses": ip_addresses,
            "broadcast_actions": [s for s in strings if "." in s and " " not in s],
            "catalog_match": sink.get("catalog_match", {}),
        }
        item["sink_semantics"] = semantic
        item["data_flow"] = {
            "data_flow_supported": flow_supported,
            "flow_status": "static_candidate",
            "evidence_level": "heuristic" if flow_supported else "limited",
            "evidence_reason": flow_reason,
            "flow_basis": ([
                "source_to_sink_call_path",
                "sink_can_hold_or_transmit_data",
            ] if flow_supported else [
                "source_to_sink_call_path",
                "sink_is_control_only",
            ]),
            "confidence": flow_confidence,
            "potential_exfiltration": leaves_device is True,
            "potential_staging": flow_supported and leaves_app is not True,
            "source_value": None,
            "sink_argument": None,
            "network_endpoints": {
                "urls": urls,
                "ip_addresses": ip_addresses,
            },
            "catalog_taint_parameter": sink.get("taint_parameter"),
            "steps": [
                "Source and sink are connected by a static call-graph route.",
                "The sink is classified as capable of holding or transmitting data.",
            ],
        }
        if include_method_evidence:
            item["data_flow"]["method_evidence"] = method_evidence_items
        item["reachability"] = {
            "call_reachable": True,
            "argument_reachable": False,
            "taint_reachable": False,
            "confirmed_runtime_flow": False,
            "evidence_level": "call_reachable",
            "note": "A call-graph candidate does not prove value propagation.",
        }
        item["boundary_evidence"] = {
            "data_leaves_app": leaves_app,
            "data_leaves_device": leaves_device,
            "egress_tier": egress_tier,
            "channel": channel,
            "boundary_state": (
                "confirmed_target" if (
                    leaves_app is True and semantic["role"] in {"external_component_delivery", "external_delivery"}
                ) else "confirmed_operation" if leaves_app is True else
                "capability_only" if leaves_app == "unknown" else
                "internal_or_private"
            ),
            "external_component_count": len(external_components),
        }
        item["execution_evidence"] = score_execution_capability(item)
        item["persistence_evidence"] = score_persistence_capability(item)
        path_role, path_role_reason = classify_path_role(item)
        item["path_role"] = path_role
        item["path_role_reason"] = path_role_reason
        # Keep path supervision separate from the APK label.  A route is not
        # malicious merely because its containing APK has a malicious label.
        item.setdefault("path_label", "unknown")
        item.setdefault("path_label_source", "unreviewed")
        if path_role == "review_only":
            item["path_context_label"] = "benign_context" if semantic.get("role") in {
                "callback_or_result", "connection_setup", "internal_staging"
            } else "review_only"
        else:
            item["path_context_label"] = "review_only"
        item["assessment"] = {
            "classification": "potential_malicious_activity",
            "risk": "needs_review",
            "malware_confirmed": False,
            "reason": "A catalogued data source reaches a classified boundary; static reachability does not establish malicious intent or value propagation.",
        }
        enriched.append(item)
    return enriched


def label_template(paths, sample_label=None, sample_class=None, sample_family=None):
    """Create compact sample metadata without inventing per-path labels.

    A sample-level label does not prove that every candidate route is
    malicious.  Per-path labels therefore stay out of the generated sidecar
    until an analyst reviews them explicitly.
    """
    label = sample_label or "unlabeled"
    training_sample = sample_label is not None
    return {
        "schema_version": "0.1",
        "training_sample": training_sample,
        "sample_label": label,
        "label_source": "user_supplied_cli" if training_sample else "unlabeled",
        "description": "Human verification labels for source-to-sink findings.",
    }


def compact_suspicious_path(path):
    """Return a readable, evidence-focused representation for the suspicious report."""
    source = path.get("source", {})
    sink = path.get("sink", {})
    nodes = path.get("nodes", [])
    data_flow = path.get("data_flow", {})
    sink_evidence = path.get("sink_evidence", {})
    def public_endpoint(item):
        # Keep the report vocabulary stable while preserving the internal
        # catalog spelling used by older inventories.
        api_type = item.get("api_type")
        if api_type == "native_or_legacy":
            api_type = "native_legacy"
        api_domain = item.get("api_domain")
        if api_domain == "native_or_legacy":
            api_domain = "native_legacy"
        return {
            "api": item.get("api"),
            "symbol": item.get("symbol"),
            "api_type": api_type,
            "api_domain": api_domain,
            "api_library": item.get("api_library"),
            "library": item.get("library"),
            "category": item.get("category"),
            "catalog_match": item.get("catalog_match", {}),
        }

    boundary = dict(path.get("boundary_evidence", {}))
    external_components = boundary.pop("external_components", None)
    if external_components is not None:
        boundary["external_component_count"] = len(external_components)

    return {
        "path_id": path.get(
            "path_id",
            f"{source.get('api', source.get('symbol'))}_to_{sink.get('api', sink.get('symbol'))}",
        ),
        "source": public_endpoint(source),
        "sink": public_endpoint(sink),
        "route": {
            "steps": nodes,
            "length": max(0, len(nodes) - 1),
            "boundary": path.get("boundary"),
            "context": path.get("context"),
        },
        "evidence": {
            "data_flow": {
                "data_flow_supported": bool(data_flow.get("data_flow_supported", False)),
                "evidence_level": data_flow.get("evidence_level", "heuristic"),
                "evidence_reason": data_flow.get("evidence_reason", "Sensitive data reaches a sink capable of staging or external transmission"),
                "flow_basis": data_flow.get("flow_basis", []),
                "confidence": data_flow.get("confidence", "medium"),
                "potential_exfiltration": data_flow.get("potential_exfiltration", False),
                "source_value": data_flow.get("source_value"),
                "sink_argument": data_flow.get("sink_argument"),
                "steps": data_flow.get("steps", []),
            },
            "sink": {
                "file_names": sink_evidence.get("file_names", []),
                "urls": sink_evidence.get("urls", []),
                "broadcast_actions": sink_evidence.get("broadcast_actions", []),
                "catalog_match": sink_evidence.get("catalog_match", {}),
            },
            "boundary": boundary,
            "sink_semantics": path.get("sink_semantics", {}),
            "execution": path.get("execution_evidence", {}),
            "persistence": path.get("persistence_evidence", {}),
        },
        "assessment": {
            "classification": "potential_malicious_activity",
            "risk": "needs_review",
            "malware_confirmed": False,
            "reason": "A catalogued data source reaches a classified boundary; static reachability does not establish malicious intent or value propagation.",
        },
    }


def remove_empty_defaults(value):
    """Compatibility helper for consumers that compact arbitrary evidence."""
    if isinstance(value, dict):
        compact = {}
        for child_key, child_value in value.items():
            if child_key == "malware_confirmed":
                continue
            if child_value is None or child_value == "":
                continue
            if child_key == "training_sample" and child_value is False:
                continue
            if child_key == "external_component_count" and child_value == 0:
                continue
            cleaned = remove_empty_defaults(child_value)
            if cleaned not in (None, {}, [], ""):
                compact[child_key] = cleaned
        return compact
    if isinstance(value, list):
        compact = [remove_empty_defaults(item) for item in value]
        return [item for item in compact if item not in (None, {}, [], "")]
    return value
