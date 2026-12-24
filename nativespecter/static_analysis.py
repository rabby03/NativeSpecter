"""Conservative cross-language static-analysis features.

These routines deliberately report evidence and hypotheses, not sound taint
proofs.  They are dependency-light so reports remain useful when an APK has
obfuscation, missing debug information, or a partially recovered native graph.
"""

import re
from .evidence import (classify_sink_boundary, classify_sink_data_flow,
                       classify_sink_device_egress, sink_semantics)


LIFECYCLE = {
    "oncreate": "component_initialization", "onstart": "component_start",
    "onstartcommand": "service_command", "onreceive": "broadcast_receive",
    "onbind": "service_bind", "onunbind": "service_unbind",
    "onhandleintent": "service_intent", "query": "provider_query",
    "insert": "provider_insert", "update": "provider_update",
    "delete": "provider_delete", "onactivityresult": "activity_result",
}
ICC_MARKERS = {
    "startactivity": "activity_launch", "startservice": "service_launch",
    "bindservice": "service_bind", "sendbroadcast": "broadcast_send",
    "sendorderedbroadcast": "broadcast_send", "setcomponent": "explicit_target",
    "setclass": "explicit_target", "contentresolver": "provider_access",
    "getcontentresolver": "provider_access", "transact": "binder_transaction",
    "putextra": "intent_data", "getextra": "intent_data",
}
REFLECTION_MARKERS = ("java.lang.reflect", "method.invoke", "constructor.newinstance",
                      "class.forname", "getdeclaredmethod", "getmethod")
DYNAMIC_LOAD_MARKERS = ("system.load", "system.loadlibrary", "runtime.load",
                        "runtime.loadlibrary", "dlopen", "android_dlopen_ext",
                        "loadlibrary")


def _text(value):
    return str(value or "").replace("/", ".").lower()


def _method_name(value):
    text = str(value or "")
    if "->" in text:
        text = text.split("->", 1)[1]
    return text.split("(", 1)[0].lower()


def _jni_export(java_name):
    """Return the conventional Java_ JNI export for a Dalvik method."""
    text = str(java_name or "")
    if not (text.startswith("L") and ";->" in text):
        return None
    klass, method = text[1:].split(";->", 1)
    method = method.split("(", 1)[0]
    encoded = klass.replace("_", "_1").replace("/", "_").replace("$", "_00024")
    return "Java_" + encoded + "_" + method.replace("_", "_1")


def _jni_export_variants(java_name):
    """Return short and overloaded JNI export spellings for a Java method."""
    short = _jni_export(java_name)
    if not short:
        return []
    variants = [short]
    descriptor = str(java_name).split("(", 1)[1].split(")", 1)[0] if "(" in str(java_name) else ""
    if descriptor:
        encoded = []
        index = 0
        while index < len(descriptor):
            char = descriptor[index]
            if char == "L":
                end = descriptor.find(";", index)
                token = descriptor[index:end + 1] if end >= 0 else descriptor[index:]
                encoded.append(token.replace("/", "_").replace("_", "_1").replace(";", "_2"))
                index = end + 1 if end >= 0 else len(descriptor)
            elif char == "[":
                encoded.append("_3")
                index += 1
            else:
                encoded.append(char)
                index += 1
        variants.append(short + "__" + "".join(encoded))
    return variants


def _jni_parameter_types(java_name):
    """Decode the Java method descriptor into ordered parameter types."""
    text = str(java_name or "")
    if "(" not in text or ")" not in text:
        return []
    descriptor = text.split("(", 1)[1].split(")", 1)[0]
    values, index = [], 0
    while index < len(descriptor):
        start = index
        while index < len(descriptor) and descriptor[index] == "[":
            index += 1
        if index >= len(descriptor):
            break
        if descriptor[index] == "L":
            end = descriptor.find(";", index)
            if end < 0:
                values.append(descriptor[start:])
                break
            index = end + 1
        else:
            index += 1
        values.append(descriptor[start:index])
    return values


def _jni_return_type(java_name):
    text = str(java_name or "")
    if ")" not in text:
        return None
    value = text.split(")", 1)[1]
    return value or None


def _jni_native_type(descriptor):
    if not descriptor:
        return None
    if descriptor == "V":
        return "void"
    if descriptor in {"Z", "B", "C", "S", "I"}:
        return "jint" if descriptor != "Z" else "jboolean"
    if descriptor == "J":
        return "jlong"
    if descriptor == "F":
        return "jfloat"
    if descriptor == "D":
        return "jdouble"
    if descriptor.startswith("["):
        return "jarray"
    if descriptor.startswith("L"):
        return "jobject"
    return "jni_value"


def _jni_reference_descriptor(descriptor):
    return bool(descriptor) and (descriptor.startswith("L") or descriptor.startswith("["))


def _jni_object_identity(java_name, native_name, parameter_mapping):
    """Create symbolic identities for Java references crossing JNI."""
    identities = []
    for item in parameter_mapping.get("parameters", []):
        descriptor = item.get("descriptor")
        if item.get("role") != "java_parameter" or not _jni_reference_descriptor(descriptor):
            continue
        identities.append({
            "identity": f"jni:{java_name}:java_p{item['java_index']}",
            "java": java_name, "native": native_name,
            "java_index": item["java_index"], "native_index": item["native_index"],
            "descriptor": descriptor, "direction": "java_to_native",
            "kind": "jni_reference_parameter", "evidence": "jni_parameter_position",
        })
    returned = parameter_mapping.get("return", {})
    if _jni_reference_descriptor(returned.get("descriptor")):
        identities.append({
            "identity": f"jni:{java_name}:return",
            "java": java_name, "native": native_name,
            "java_index": None, "native_index": "return",
            "descriptor": returned["descriptor"], "direction": "native_to_java",
            "kind": "jni_reference_return", "evidence": "jni_return_descriptor",
        })
    return identities


def _validate_jni_native_signature(native_item, mapping):
    """Validate JNI arity/type evidence against a recovered native signature."""
    signature = native_item.get("signature") if isinstance(native_item, dict) else None
    if not signature:
        return {"status": "unavailable", "evidence": "native_signature_missing"}
    text = str(signature)
    if "(" not in text or ")" not in text:
        return {"status": "unavailable", "signature": text, "evidence": "native_signature_unparseable"}
    args = text.split("(", 1)[1].split(")", 1)[0].strip()
    native_count = 0 if not args or args == "void" else len([part for part in args.split(",") if part.strip()])
    expected = mapping.get("native_parameter_count")
    return {"status": "match" if native_count == expected else "arity_mismatch",
            "signature": text, "observed_parameter_count": native_count,
            "expected_parameter_count": expected, "evidence": "native_signature_arity"}


def _jni_parameter_mapping(java_name, java_item=None):
    """Map Java parameters to the native JNI ABI parameter positions."""
    java_item = java_item or {}
    params = _jni_parameter_types(java_name)
    return_descriptor = _jni_return_type(java_name)
    is_static = bool(java_item.get("is_static", java_item.get("static", False)))
    receiver = "jclass" if is_static else "jobject"
    mapping = [
        {"java_index": None, "native_index": 0, "role": "jni_env", "type": "JNIEnv*"},
        {"java_index": None, "native_index": 1, "role": "class_or_instance", "type": receiver},
    ]
    for index, descriptor in enumerate(params):
        mapping.append({"java_index": index, "native_index": index + 2,
                        "role": "java_parameter", "descriptor": descriptor})
    return {
        "java_parameter_count": len(params),
        "native_parameter_count": len(params) + 2,
        "receiver_type": receiver,
        "return": {"descriptor": return_descriptor,
                    "native_type": _jni_native_type(return_descriptor),
                    "role": "java_return_value"},
        "parameters": mapping,
        "evidence": "method_descriptor_and_jni_abi",
    }


def _java_method_parts(name):
    text = str(name or "")
    owner, method = (text.split("->", 1) + [""])[:2] if "->" in text else ("", text)
    return owner, method.split("(", 1)[0]


def analyze_java_features(functions, manifest=None, edges=None):
    """Classify lifecycle, ICC, reflection and loading evidence in Java data."""
    lifecycle, icc, reflection, dynamic = [], [], [], []
    names = list(functions or []) + list(edges or [])
    for function in names:
        if isinstance(function, dict) and "caller" in function:
            names_to_scan = (function.get("caller"), function.get("callee"))
        else:
            names_to_scan = (function,)
        for function in names_to_scan:
            if function is None:
                continue

            name = function.get("name", function) if isinstance(function, dict) else function
            text = _text(name)
            method = _method_name(name)
            if method in LIFECYCLE:
                lifecycle.append({"method": name, "role": LIFECYCLE[method], "evidence": "method_name"})
            for marker, role in ICC_MARKERS.items():
                if marker in text:
                    icc.append({"method": name, "api": marker, "role": role, "evidence": "method_name"})
            if any(marker in text for marker in REFLECTION_MARKERS):
                reflection.append({"method": name, "evidence": "reflection_api_name"})
            if any(marker in text for marker in DYNAMIC_LOAD_MARKERS):
                dynamic.append({"method": name, "evidence": "dynamic_loader_api_name"})
    components = (manifest or {}).get("components", [])
    return {
        "lifecycle": {"callbacks": lifecycle, "components": components},
        "icc": {"operations": icc},
        "reflection": {"uses": reflection},
        "dynamic_loading": {"uses": dynamic},
    }


def resolve_jni_bridges(java_functions, native_functions, native_prefix="", method_evidence=None,
                        include_instruction_evidence=True):
    """Resolve conventional JNI, dynamic registration, and callbacks.

    The result contains both directions: Java-to-native entry points and
    native-to-Java callback/lookup edges.  Every unresolved registration or
    callback remains in the evidence so graph consumers can review it.
    """
    native_by_name = {str(item.get("name", "")): item for item in native_functions or []
                      if isinstance(item, dict) and item.get("name")}
    java_items = [item if isinstance(item, dict) else {"name": item} for item in java_functions or []]
    # One-time suffix index for the fallback lookup below.  Native names are
    # prefixed ("libfoo.so:Java_..."), so a direct name lookup misses and the
    # old code rescanned every native name with endswith() for every Java
    # method -- O(len(java) * len(native)), which takes tens of minutes on
    # apps with ~10^4-10^5 methods.  JNI export spellings contain neither
    # ":" nor "/", so tail-after-last-separator == exported is equivalent
    # to the old endswith(":" + exported) / endswith("/" + exported) test,
    # and setdefault keeps the old first-match-in-insertion-order result.
    #
    # Radare2 (afllj) names defined symbols "sym.<name>" / "rsym.<name>" and
    # imports "sym.imp.<name>", none of which is part of the ELF symbol name:
    # a real JNI export arrives as "libfoo.so:sym.Java_..." while the lookup
    # key is the bare "Java_...".  Strip the radare2 namespace for defined
    # symbols only.  Imports go in a separate fallback index: an import stub
    # in one library must never shadow the defined export in another, and a
    # bridge ending at an import is weaker evidence (the implementation
    # lives in whatever library defines the symbol).
    native_by_suffix = {}
    native_import_by_suffix = {}
    for native_name, native_item in native_by_name.items():
        tail = native_name.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
        is_import = (
            tail.startswith(("sym.imp.", "imp."))
            or bool(native_item.get("is_external"))
        )
        for prefix in ("sym.imp.", "imp.", "rsym.", "sym."):
            if tail.startswith(prefix):
                tail = tail[len(prefix):]
                break
        index = native_import_by_suffix if is_import else native_by_suffix
        index.setdefault(tail, native_name)
    java_by_name = {}
    for item in java_items:
        java_by_name.setdefault(item.get("name"), item)
    bridges, unresolved, registrations, callbacks, lookups = [], [], [], [], []
    for item in java_functions or []:
        name = item.get("name", item) if isinstance(item, dict) else item
        exports = _jni_export_variants(name)
        if not exports:
            continue
        target = next((candidate for exported in exports
                       for candidate in (native_prefix + exported, exported)
                       if candidate in native_by_name), None)
        target_is_import = False
        if not target:
            target = next((native_by_suffix[exported] for exported in exports
                           if exported in native_by_suffix), None)
        if not target:
            target = next((native_import_by_suffix[exported] for exported in exports
                           if exported in native_import_by_suffix), None)
            target_is_import = target is not None
        # Every Dalvik method has a synthesizable Java_... spelling, so a
        # name alone is not JNI evidence.  Without a recovered native target,
        # only a method actually declared `native` (is_native from DEX)
        # earns an (unresolved) bridge; ordinary Java methods -- e.g. all
        # methods of an APK with 0 native libraries -- must not each become
        # a phantom bridge to "<unresolved-native>:Java_...".
        if not target and not (isinstance(item, dict) and item.get("is_native")):
            continue
        record = {"java": name, "jni_export": exports[0], "jni_export_variants": exports,
                  "parameter_mapping": _jni_parameter_mapping(name, item),
                  "resolution": "conventional_export", "direction": "java_to_native"}
        if target:
            if target_is_import:
                record.update({"native": target, "confidence": "medium",
                               "evidence": "Java_ name mapping (imported symbol; definition in another library)"})
            else:
                record.update({"native": target, "confidence": "high", "evidence": "Java_ name mapping"})
            record["signature_validation"] = _validate_jni_native_signature(
                native_by_name.get(target), record["parameter_mapping"])
            record["object_identity"] = _jni_object_identity(name, target, record["parameter_mapping"])
            bridges.append(record)
        else:
            # Use the most specific (overload-mangled) spelling as the
            # placeholder identity: the short spelling is shared by every
            # overload, which would turn the placeholder into a hub edge
            # joining overloads that were never recovered as one symbol.
            unresolved_target = f"<unresolved-native>:{exports[-1]}"
            record.update({
                "native": unresolved_target,
                "confidence": "unresolved",
                "evidence": "native export not recovered",
                "unresolved": True,
            })
            unresolved.append(record)
            # Keep an explicit bridge edge so candidate-path search can still
            # traverse Java native methods whose JNI target was not recovered.
            bridges.append(record)
    java_by_short = {}
    for item in java_items:
        owner, short = _java_method_parts(item.get("name"))
        java_by_short.setdefault(short, []).append((owner, item.get("name")))

    # Lazily built suffix index for RegisterNatives target lookup below:
    # suffix -> first native name (insertion order) ending in "_" + suffix
    # or "::" + suffix.  Built only if a registration actually matches,
    # replacing a full scan of every native name per registered method.
    registration_suffix_index = None

    def registration_target(short):
        nonlocal registration_suffix_index
        if registration_suffix_index is None:
            registration_suffix_index = {}
            # Defined symbols first so an import stub (sym.imp.*) in another
            # library never shadows the real RegisterNatives target;
            # setdefault keeps the first (defined) entry per suffix.
            ordered_names = sorted(
                native_by_name,
                key=lambda n: bool(
                    n.rsplit(":", 1)[-1].rsplit("/", 1)[-1].startswith(("sym.imp.", "imp."))
                    or native_by_name[n].get("is_external")
                ),
            )
            for native_name in ordered_names:
                start = 0
                while True:
                    pos = native_name.find("_", start)
                    if pos < 0:
                        break
                    registration_suffix_index.setdefault(
                        native_name[pos + 1:], native_name)
                    start = pos + 1
                start = 0
                while True:
                    pos = native_name.find("::", start)
                    if pos < 0:
                        break
                    registration_suffix_index.setdefault(
                        native_name[pos + 2:], native_name)
                    start = pos + 2
        return registration_suffix_index.get(short)

    for item in native_functions or []:
        name = item.get("name", item) if isinstance(item, dict) else item
        instructions = ""
        if include_instruction_evidence and isinstance(item, dict):
            instructions = " ".join(str(value) for value in item.get("instructions", []))
        native_text = f"{name} {instructions}"
        if "JNI_OnLoad" in str(name) or "JNI_OnLoad" in instructions:
            bridges.append({"native": name, "resolution": "registration_entrypoint",
                            "direction": "native_to_java", "confidence": "medium", "evidence": "JNI_OnLoad"})
        if include_instruction_evidence and re.search(r"RegisterNatives|JNINativeMethod", native_text, re.IGNORECASE):
            strings = re.findall(r'"([^"\n]+)"', instructions)
            # Equivalent field-word match without compiling one regex per
            # Java method short name and testing it against every short.
            words = set(re.findall(r"[A-Za-z0-9_$]+", instructions))
            method_names = sorted({short for short in set(strings) | words
                                   if short in java_by_short})
            registered_any = False
            for short in method_names:
                owners = java_by_short[short]
                # A RegisterNatives entry can only target a method declared
                # `native`.  Name-only matching would otherwise bridge every
                # same-named method in every class.  When DEX metadata is
                # present (is_native key), restrict to declared natives;
                # legacy inputs without the key keep the old behaviour.
                if any("is_native" in (java_by_name.get(java_name) or {})
                       for _, java_name in owners):
                    owners = [
                        (owner, java_name) for owner, java_name in owners
                        if (java_by_name.get(java_name) or {}).get("is_native")
                    ]
                for owner, java_name in owners:
                    registered_any = True
                    native_target = registration_target(short)
                    record = {"java": java_name, "native": native_target or name,
                              "registration_function": name, "method_name": short,
                              "parameter_mapping": _jni_parameter_mapping(java_name,
                                                                            java_by_name.get(java_name, {})),
                              "resolution": "dynamic_RegisterNatives", "direction": "java_to_native",
                              "evidence": "RegisterNatives/JNINativeMethod",
                              "confidence": "high" if native_target else "medium"}
                    record["object_identity"] = _jni_object_identity(
                        java_name, record["native"], record["parameter_mapping"])
                    record["signature_validation"] = _validate_jni_native_signature(
                        native_by_name.get(record["native"]), record["parameter_mapping"])
                    registrations.append(record)
                    bridges.append(record)
            if not registered_any:
                unresolved.append({"native": name, "resolution": "dynamic_RegisterNatives",
                                   "confidence": "unresolved", "evidence": "registration target not recovered"})
        callback_patterns = []
        if include_instruction_evidence:
            callback_patterns = re.findall(r"(?:Call(?:Static|Nonvirtual)?[A-Za-z]*Method|GetMethodID|GetStaticMethodID)\b[^\n]*", instructions, re.IGNORECASE)
        for callback_text in callback_patterns:
            strings = set(re.findall(r'"([^"\n]+)"', callback_text))
            candidates = [(owner, java_name) for short, values in java_by_short.items() if short in strings
                          for owner, java_name in values]
            record = {"native": name, "operation": callback_text, "direction": "native_to_java",
                      "resolution": "jni_callback_lookup", "java_candidates": [value for _, value in candidates],
                      # Short-name lookup cannot distinguish same-named
                      # methods in different classes; only a unique
                      # candidate earns high confidence.
                      "confidence": "high" if len(candidates) == 1 else "medium" if candidates else "low",
                      "evidence": "JNI method lookup/call"}
            callbacks.append(record)
            if candidates:
                for _, java_name in candidates:
                    callback = {**record, "java": java_name,
                                "parameter_mapping": _jni_parameter_mapping(java_name)}
                    callback["value_transfer"] = {
                        "direction": "native_to_java",
                        "return_descriptor": callback["parameter_mapping"]["return"].get("descriptor"),
                        "return_token": f"jni_callback:{java_name}:return",
                    }
                    bridges.append(callback)
            else:
                unresolved.append(record)
            lookups.append(record)
    object_identities = [identity for bridge in bridges for identity in bridge.get("object_identity", [])]
    return {"bridges": bridges, "unresolved": unresolved, "registrations": registrations,
            "callbacks": callbacks, "lookups": lookups,
            "object_identities": object_identities,
            "statistics": {"resolved": len([b for b in bridges if b.get("java") and not b.get("unresolved")]),
                            "unresolved": len(unresolved), "registrations": len(registrations),
                            "callbacks": len(callbacks), "lookups": len(lookups),
                            "object_identities": len(object_identities)}}


def bridge_edges(jni_result):
    edges = []
    for item in jni_result.get("bridges", []):
        if not item.get("java") or not item.get("native"):
            continue
        direction = item.get("direction", "java_to_native")
        caller, callee = (item["native"], item["java"]) if direction == "native_to_java" else (item["java"], item["native"])
        mapping = item.get("parameter_mapping") or {}
        mapped_parameters = [
            parameter for parameter in mapping.get("parameters", [])
            if parameter.get("role") == "java_parameter"
        ]
        value_transfer = item.get("value_transfer")
        byte_flow = {
            "kind": "jni_parameter_or_return",
            "direction": direction,
            "mapped_parameter_count": len(mapped_parameters),
            "mapped_parameters": mapped_parameters,
            "return_descriptor": (mapping.get("return") or {}).get("descriptor"),
            "return_transfer": bool(
                isinstance(value_transfer, dict)
                and value_transfer.get("return_token")
            ),
            "signature_evidence": bool(mapping),
        }
        edges.append({"caller": caller, "callee": callee, "kind": "jni_bridge",
                      "direction": direction, "resolution": item["resolution"],
                      "confidence": item["confidence"], "evidence": item["evidence"],
                      "parameter_mapping": mapping,
                      "object_identity": item.get("object_identity", []),
                      "value_transfer": value_transfer,
                      "byte_flow": byte_flow})
    return edges


def annotate_paths(paths):
    """Add heuristic propagation and alias metadata to candidate routes."""
    result = []
    for path in paths:
        item = dict(path)
        nodes = item.get("nodes", [])
        bridges = [node for node in nodes if "jni" in _text(node)]
        sink = item.get("sink", {})
        flow_supported, flow_confidence, flow_reason = classify_sink_data_flow(sink)
        semantic = sink_semantics(sink) or {}
        leaves_app, channel = classify_sink_boundary(sink)
        leaves_device, _ = classify_sink_device_egress(sink)
        if semantic.get("role") == "connection_setup":
            leaves_app = "unknown"
            channel = "network_connection"
        elif semantic.get("role") in {"internal_staging", "callback_or_result"}:
            leaves_app = False
            channel = semantic.get("channel", "internal")
        elif semantic.get("role") in {"external_component_delivery", "external_delivery"}:
            leaves_app = True if sink.get("target_exported") is True else "unknown"
            channel = semantic.get("channel", "exported_broadcast_or_component")
        item["data_flow"] = {**item.get("data_flow", {}),
                              "data_flow_supported": flow_supported,
                              "flow_status": "static_candidate",
                              "evidence_level": "heuristic" if flow_supported else "limited",
                              "evidence_reason": flow_reason,
                              "flow_basis": (["source_to_sink_call_path",
                                               "sink_can_hold_or_transmit_data"]
                                              if flow_supported else
                                              ["source_to_sink_call_path",
                                               "sink_is_control_only"]),
                              "confidence": flow_confidence,
                              "potential_exfiltration": leaves_device is True,
                              "potential_staging": flow_supported and leaves_app is not True,
                              "propagation": "heuristic_call_route",
                              "source_to_sink_steps": max(0, len(nodes) - 1),
                              "argument_tracking": "not_available_without_ir"}
        item["sink_semantics"] = semantic
        item["boundary_evidence"] = {
            **item.get("boundary_evidence", {}),
            "data_leaves_app": leaves_app,
            "data_leaves_device": leaves_device,
            "channel": channel,
            "boundary_state": "confirmed_target" if leaves_app is True else "capability_only",
        }
        item["alias_analysis"] = {"mode": "symbol_identity_and_path_context",
                                   "aliases": [], "shared_path_nodes": nodes[1:-1],
                                   "jni_boundary_count": len(bridges),
                                   "confidence": "low"}
        result.append(item)
    return result


def static_flow_summary(paths):
    supported = sum(bool(path.get("data_flow", {}).get("data_flow_supported")) for path in paths or [])
    return {"candidate_paths": len(paths or []), "supported_flows": supported,
            "heuristic_flows": supported,
            "points_to": {"mode": "not_sound", "resolved_aliases": 0},
            "note": "Static reports track symbols and route context; they do not prove byte-level taint."}
