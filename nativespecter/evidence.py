"""Evidence enrichment for source-to-sink reports.

This module records static evidence and deliberately does not claim taint
proof when only a call-graph route is available.
"""

import re


URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)
STRING_RE = re.compile(r"\"([^\"]{1,300})\"")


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
    non_data_apis = {
        "memcpy", "memmove", "memset", "memchr", "memcmp", "bcopy", "bzero",
        "strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp",
        "strlen", "strnlen", "jni_onload", "registernatives", "register_natives",
        "open_device", "socket", "connect", "close", "dup", "dup2", "fcntl",
        "fork", "vfork", "clone", "wait", "waitpid", "waitid", "kill",
        "raise", "abort", "_exit", "exit", "getpid", "getppid", "gettid",
        "getuid", "geteuid", "getgid", "getegid", "clock_gettime",
        "gettimeofday", "nanosleep", "sleep", "sched_yield", "sysconf",
        "getpagesize", "getrlimit", "prlimit",
    }
    if api_leaf in non_data_apis or symbol_leaf in non_data_apis:
        return False, "non_data_api"
    if any(marker in symbol for marker in ("jni_onload", "registernatives")):
        return False, "native_entrypoint"
    if any(marker in category for marker in (
        "native_entry_bridge", "native_method_entry", "callback_registration",
        "process_identity", "process_control", "timing_source", "timing_context",
    )):
        return False, "control_or_entry_source"

    data_markers = (
        "read", "receiv", "input", "collect", "capture", "obtain", "query",
        "extract", "enumerat", "monitor", "observ", "inspect", "database",
        "filesystem", "file_", "_file", "media", "message", "record", "text",
        "event", "buffer", "memory", "payload", "content", "credential", "token",
        "cookie", "setting", "configuration", "identity", "metadata", "state",
        "sensor", "location", "camera", "audio", "video", "clipboard", "network",
        "telephony", "account", "contact", "notification", "shared_storage",
        "taint_parameter", "data", "value", "result", "signal",
    )
    if any(marker in text for marker in data_markers):
        return True, "data_producer_or_input"
    return False, "no_data_source_semantics"


def _has_operation(operation, marker):
    """Match an operation leaf without matching a larger identifier."""
    return bool(re.search(
        rf"(?<![a-z0-9_]){re.escape(marker)}(?=$|[^a-z0-9_])",
        operation,
    ))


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
    if any(_has_operation(operation, marker) for marker in (
        "sendbroadcast", "sendorderedbroadcast", "startactivity",
        "startservice", "bindservice", "binder.transact", "transact",
        "binder_transaction", "ioctl_binder_write", "binder_write_read",
    )):
        return {"id": "component_delivery", "role": "external_component_delivery",
                "channel": "exported_broadcast_or_component", "leaves_app": True,
                "data_bearing": True, "confidence": "medium"}
    if any(_has_operation(operation, marker) for marker in (
        "intent.action_send", "intent.action_sendto", "action_send", "action_sendto",
    )):
        return {"id": "external_share_or_message", "role": "external_delivery",
                "channel": "external_share", "leaves_app": True,
                "data_bearing": True, "confidence": "low"}
    if (boundary == "network_connection" or api in {"connect", "socket", "socket_connect"}
            or symbol.endswith(".connect") or "->connect(" in symbol
            or symbol in {"ssl_connect", "socket", "getaddrinfo"}):
        return {"id": "network_connection_setup", "role": "connection_setup",
                "channel": "network_connection", "leaves_app": False,
                "data_bearing": False, "confidence": "high"}
    if any(_has_operation(operation, marker) for marker in (
        "requestlocationupdates", "onlocationresult", "networkresponse",
        "websocketlistener.onmessage", "onmessage", "tasksnapshot",
    )):
        return {"id": "inbound_or_collection_callback", "role": "callback_or_result",
                "channel": "internal", "leaves_app": False,
                "data_bearing": False, "confidence": "high"}
    if any(_has_operation(operation, marker) for marker in (
        "newcall", "baseurl", "requestbody.create", "newurlrequestbuilder",
        "uploaddataprovider", "stringrequest", "jsonobjectrequest",
        "createformdata", "getreference", "collection", "launchbillingflow",
        "loadad", "initialize", "bitmap.compress", "bitmap.getpixels",
        "media.externa", "parcel.write", "parcel::write", "getoutputstream",
    )):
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
    non_egress_operations = (
        "requestlocationupdates", "locationcallback.onlocationresult",
        "launchbillingflow", "loadad", "initialize", "newcall", "baseurl",
        "requestbody.create", "stringrequest", "jsonobjectrequest", "networkresponse",
        "newurlrequestbuilder", "uploaddataproviders.create", "onmessage",
        "tasksnapshot", "createformdata", "getreference", "collection",
        "parcel.write", "parcel::write", "getoutputstream",
        "media.externa", "bitmap.compress", "bitmap.getpixels",
    )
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
    if any(marker in operation for marker in non_egress_operations):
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
    output_markers = (
        "network_output", "networkoutput", "network_sink", "network_send",
        "network_exfiltration", "exfiltration", "data_exfiltration",
        "cloud_exfiltration", "c2output", "command_channel", "remote_operator",
        "upload", "uploads", "transmit", "transmits", "sendpayload",
        "http_output", "socket_output", "websocket_output", "external_endpoint",
    )
    if explicit or any(marker in text for marker in output_markers):
        return True, "network_output"

    # Other app/process or device boundaries.  These markers intentionally
    # require an output/send/share operation; merely mentioning a subsystem
    # (for example, Bluetooth control or a private SQLite write) is not enough.
    if any(marker in text for marker in (
        "sms_output", "sms_send", "mms_output", "send_sms", "send_mms",
        "email_output", "mail_output", "email_send", "mail_send",
        "telephony_output", "call_output", "message_forwarding",
    )):
        return True, "telephony_or_messaging"
    if any(marker in text for marker in (
        "sendbroadcast", "broadcast_output", "broadcast_send",
    )):
        return True, "exported_broadcast_or_component"
    if any(marker in text for marker in (
        "ipc_output", "binder_transaction", "intent_output", "component_output",
        "share_data", "external_share", "cross_process_output", "interprocess_output",
    )):
        return True, "ipc_or_component"
    if any(marker in text for marker in (
        "clipboard_output", "setprimaryclip", "clipboard_share",
    )):
        return True, "clipboard"
    if any(marker in text for marker in (
        "shared_storage", "external_storage", "mediastore_output",
        "public_file", "shared_file", "document_share",
    )):
        return True, "shared_or_public_storage"
    if any(marker in text for marker in (
        "bluetooth_output", "bluetooth_send", "nfc_output", "nfc_send",
        "usb_output", "usb_send", "peripheral_output", "hci_output",
    )):
        return True, "bluetooth_nfc_usb"
    if any(marker in text for marker in (
        "notification_output", "notification_post", "statusbar_output",
        "log_output", "system_log",
    )):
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
    if any(marker in f"{api} {symbol}" for marker in (
        "requestlocationupdates", "locationcallback.onlocationresult",
        "launchbillingflow", "loadad", "initialize", "newcall", "baseurl",
        "requestbody.create", "stringrequest", "jsonobjectrequest", "networkresponse",
        "newurlrequestbuilder", "uploaddataproviders.create", "onmessage",
        "tasksnapshot", "createformdata", "getreference", "collection",
        "parcel.write", "parcel::write", "getoutputstream",
        "media.externa", "bitmap.compress", "bitmap.getpixels",
    )):
        return False, "low", "This operation observes, initializes, or controls a service rather than carrying a payload out."

    control_markers = (
        "process_control", "permission_change", "permission_control", "crypto_only",
        "lifecycle", "callback", "schedule", "scheduling", "persistence_control",
        "background_persistence", "service_control", "device_control", "hal_control",
        "_control", "control_sink",
    )
    data_markers = (
        "network_output", "networkoutput", "network_sink", "exfiltration", "upload",
        "transmit", "send_data", "sendpayload", "file_output", "fileoutput",
        "database", "sqlite", "buffer", "cache", "staging", "sms", "mms",
        "email", "mail", "clipboard", "shared_storage", "external_storage",
        "ipc", "binder", "broadcast", "intent_output", "external_share",
        "bluetooth", "nfc", "usb", "peripheral_output", "output", "write",
    )
    strong_data_markers = (
        "network_output", "networkoutput", "network_sink", "exfiltration", "upload",
        "transmit", "send_data", "sendpayload", "file_output", "fileoutput",
        "database", "sqlite", "buffer", "cache", "staging", "sms", "mms",
        "email", "mail", "clipboard", "shared_storage", "external_storage",
        "ipc", "binder", "broadcast", "intent_output", "external_share",
        "output", "write", "command_channel", "c2output",
    )
    if any(marker in text for marker in control_markers) and not any(marker in text for marker in strong_data_markers):
        return False, "low", "Sink is control-only and is not classified as a data-bearing output."
    if any(marker in text for marker in data_markers):
        return True, "medium", "Sensitive data reaches a sink capable of staging or external transmission"
    return False, "low", "Sink semantics do not identify a data-bearing output or staging operation."


def score_path_evidence(path):
    """Score path evidence independently of the learned classifier.

    The score is intentionally auditable: it rewards a data-bearing source
    reaching a sink that can carry data outside the app, and does not treat a
    control-only or private sink as exfiltration.
    """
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
    if leaves_device is True:
        score += 30
        reasons.append("confirmed_device_egress")
    elif leaves_app is True and flow.get("data_flow_supported") is True:
        score += 30
        reasons.append("confirmed_external_boundary_candidate")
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
        score += 25
        reasons.append("data_bearing_external_sink")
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

    source_text = " ".join(str(source.get(key, "")) for key in (
        "api", "category", "api_domain", "taint_parameter"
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


def collect_method_evidence(call_graph):
    """Collect constants and invocation text from methods when available."""
    evidence = {}
    for node in call_graph.nodes:
        try:
            name = f"{node.get_class_name()}->{node.get_name()}{node.get_descriptor()}"
        except Exception:
            continue
        text = _method_text(node)
        evidence[name] = {
            "strings": sorted(set(STRING_RE.findall(text))),
            "urls": sorted(set(URL_RE.findall(text))),
            "instructions": text.splitlines(),
        }
    return evidence


def _path_method_evidence(path, method_evidence):
    result = []
    for node in path.get("nodes", []):
        item = method_evidence.get(node)
        if item:
            result.append({"method": node, **item})
    return result


def enrich_paths(paths, method_evidence=None, manifest=None):
    """Attach source/sink evidence and conservative boundary assessment."""
    method_evidence = method_evidence or {}
    manifest = manifest or {"permissions": [], "components": []}
    enriched = []
    for path in paths:
        item = dict(path)
        source = item.get("source", {})
        sink = item.get("sink", {})
        method_evidence_items = _path_method_evidence(item, method_evidence)
        strings = sorted({s for method in method_evidence_items for s in method["strings"]})
        urls = sorted({u for method in method_evidence_items for u in method["urls"]})
        sink_category = str(sink.get("category") or sink.get("api", ""))
        semantic = sink_semantics(sink) or {
            "id": "unclassified_sink", "role": "unknown_sink",
            "channel": None, "leaves_app": None, "data_bearing": None,
            "confidence": "low",
        }
        sink_text = " ".join(
            str(sink.get(key, ""))
            for key in ("api", "symbol", "api_domain", "api_library", "category", "boundary")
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
        external_components = [
            c for c in manifest.get("components", [])
            if c.get("exported") is True
        ]
        target_names = {
            str(sink.get(key)).lower()
            for key in ("target_component", "component", "target_class")
            if sink.get(key)
        }
        target_component_exported = any(
            str(component.get("name", "")).lower() in target_names
            for component in external_components
        )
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
        item["source_evidence"] = {
            "api": source.get("api"),
            "symbol": source.get("symbol"),
            "category": source.get("api_domain"),
            "confidence": "catalog_match",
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
            "broadcast_actions": [s for s in strings if "." in s and " " not in s],
            "permissions": manifest.get("permissions", []),
        }
        item["sink_semantics"] = semantic
        flow_supported, flow_confidence, flow_reason = classify_sink_data_flow(sink)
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
            # Catalog taint metadata describes a possible parameter, not a
            # value observed on this route.  Keep it separate so it cannot be
            # mistaken for propagation evidence.
            "sink_argument": None,
            "catalog_taint_parameter": sink.get("taint_parameter"),
            "steps": [
                "Source and sink are connected by a static call-graph route.",
                "The sink is classified as capable of holding or transmitting data.",
            ],
            "method_evidence": method_evidence_items,
        }
        item["boundary_evidence"] = {
            "data_leaves_app": leaves_app,
            "data_leaves_device": leaves_device,
            "channel": channel,
            "boundary_state": (
                "confirmed_target" if (
                    leaves_app is True and semantic["role"] in {"external_component_delivery", "external_delivery"}
                ) else "confirmed_operation" if leaves_app is True else
                "capability_only" if leaves_app == "unknown" else
                "internal_or_private"
            ),
            "external_components": external_components,
        }
        item["assessment"] = {
            "classification": "potential_malicious_activity",
            "risk": "needs_review",
            "malware_confirmed": False,
            "reason": "Sensitive source reaches a potentially dangerous sink; manual validation is required.",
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
    training_sample = any(value is not None for value in (sample_label, sample_class, sample_family))
    return {
        "schema_version": "0.1",
        "training_sample": training_sample,
        "sample_label": label,
        "sample_class": sample_class,
        "sample_family": sample_family,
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
        }

    boundary = dict(path.get("boundary_evidence", {}))
    external_components = boundary.pop("external_components", [])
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
            },
            "boundary": boundary,
            "sink_semantics": path.get("sink_semantics", {}),
        },
        "assessment": {
            "classification": "potential_malicious_activity",
            "risk": "needs_review",
            "malware_confirmed": False,
            "reason": "Sensitive source reaches a potentially dangerous sink; manual validation is required.",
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
