"""Dependency-light static-analysis summaries for the six core gaps.

This module creates an IR-like normalized view and conservative points-to,
JNI, ICC, reflection, loading, and flow summaries.  It intentionally records
assumptions and unresolved cases instead of presenting heuristics as proofs.
"""

import re
from collections import deque
from functools import lru_cache

from .static_analysis import _jni_parameter_mapping
from .ir import build_unified_ir
from .runtime_validation import validate_runtime_trace


REFLECTION_RE = re.compile(r"Class\.forName|loadClass|getMethod|getDeclaredMethod|Method\.invoke", re.IGNORECASE)
LOAD_RE = re.compile(r"(?:System|Runtime)\.load(?:Library)?|dlopen|android_dlopen_ext", re.IGNORECASE)
STRING_RE = re.compile(r'"([^"\n]{1,200})"')
LENGTH_RE = re.compile(r"\b(?:strlen|strnlen|GetArrayLength|GetStringUTFLength|GetStringLength|sizeof)\b[^\n]*", re.I)
BUFFER_RE = re.compile(r"\b(?:malloc|calloc|realloc|memcpy|memmove|GetByteArrayElements|GetPrimitiveArrayCritical|NewByteArray|NewStringUTF|read|recv)\b[^\n]*", re.I)
BYTE_CALL_RE = re.compile(r"\b(memcpy|memmove|read|recv|recvfrom|send|sendto|GetStringUTFChars|GetStringChars|GetByteArrayElements|GetPrimitiveArrayCritical|NewStringUTF|NewByteArray)\b(?:\s*\(([^)]*)\)|\s+(.+))", re.I)
REGISTER_TOKEN_RE = re.compile(r"\b(?:v\d+|p\d+|x\d+|w\d+|r\d+)\b", re.I)
POINTER_EXPR_RE = re.compile(r"(?:\[\s*(?P<base>sp|fp|x\d+|r\d+|v\d+|p\d+)\s*(?:(?P<op>[+-])\s*(?P<offset>0x[0-9a-f]+|\d+))?\s*\]|(?P<reg>sp|fp|x\d+|r\d+|v\d+|p\d+))", re.I)
NATIVE_OPERATION_RE = re.compile(r"\b(read|write|pread|pwrite|open|openat|close|ioctl|mmap|munmap|connect|send|sendto|recv|recvfrom|socket|execve|fork|clone|kill|unlink|rename|stat|access|syscall|dlsym)\b", re.IGNORECASE)
MOVE_RE = re.compile(r"\b(?:move(?:-object)?|move-result(?:-object)?)\s+(v\d+|p\d+)\s*,?\s*(v\d+|p\d+)?", re.IGNORECASE)
ALLOC_RE = re.compile(r"\bnew-instance\s+(v\d+|p\d+)\s*,\s*([^\s]+)", re.IGNORECASE)
FIELD_RE = re.compile(r"\b((?:iget|iput|sget|sput)(?:-[^\s]+)?)\s+([^,\s]+)(?:,\s*([^,\s]+))?(?:,\s*([^\s]+))?", re.IGNORECASE)
ARRAY_RE = re.compile(r"\b((?:aget|aput)(?:-[^\s]+)?)\s+([^,\s]+)(?:,\s*([^,\s]+))?(?:,\s*([^\s]+))?", re.IGNORECASE)
NATIVE_MOVE_RE = re.compile(r"\b(?:mov|move|ldr|str|lea)\s+([rx]\d+|[re]\d+),\s*([rx]\d+|[re]\d+)", re.IGNORECASE)
INVOKE_RE = re.compile(r"\b(?:invoke-[^\s]+|call|bl|blr|jal|jalr)\s+(.+)", re.IGNORECASE)
REGISTER_RE = re.compile(r"\b(?:v\d+|p\d+|[xrw]\d+|r\d+)\b", re.IGNORECASE)
MOVE_RESULT_RE = re.compile(r"\bmove-result(?:-object|-wide)?\s+(v\d+|p\d+|[xrw]\d+|r\d+)", re.IGNORECASE)


def _name(item):
    return item.get("name", "") if isinstance(item, dict) else str(item)


def _normalize_class_name(value):
    """Normalize DEX/JVM class names for manifest ownership matching."""
    value = str(value or "").lstrip("L").split(";", 1)[0].replace("/", ".")
    return value.lstrip(".")


def build_static_ir(functions, edges, method_evidence=None):
    """Build a normalized function/invocation/operation representation."""
    return build_unified_ir(functions, edges, method_evidence)


def infer_points_to(method_evidence=None, functions=None, edges=None):
    """Compute a conservative interprocedural points-to summary.

    The analysis uses a finite, allocation-site abstract domain.  It first
    interprets local register/field/array operations, then propagates formal
    parameters and return objects over the supplied call graph until a fixed
    point is reached.  Unknown calls are retained as unresolved evidence.
    This is substantially stronger than a local alias scan, while remaining
    conservative when bytecode/native call-site details are unavailable.
    """
    aliases, allocations, strings, fields, arrays, native_aliases = [], [], [], [], [], []
    points_to_sets = {}
    method_summaries = []
    parameter_points_to = {}
    context_parameter_points_to = {}
    return_points_to = {}
    field_points_to = {}
    array_points_to = {}
    unresolved_calls = []
    call_sites = []
    heap_locations = set()
    heap_objects = {}
    object_fields = {}
    array_elements = {}
    object_graph = {}
    strong_updates = []
    weak_updates = []

    def add_point(method, variable, *abstracts):
        points_to_sets.setdefault(f"{method}:{variable}", set()).update(abstracts)

    evidence_by_method = method_evidence or {}
    local_returns = {}
    local_calls = []
    for method, evidence in evidence_by_method.items():
        instructions = evidence.get("instructions", []) if isinstance(evidence, dict) else []
        returned = []
        last_result = set()
        for instruction in instructions:
            text = str(instruction)
            move = MOVE_RE.search(text)
            if move and move.group(2):
                aliases.append({"method": method, "from": move.group(2), "to": move.group(1),
                                "kind": "register_alias", "confidence": "medium"})
                source = points_to_sets.get(f"{method}:{move.group(2)}", set())
                for abstract in source:
                    add_point(method, move.group(1), abstract)
                if "move-result" in text.lower():
                    last_result.update(source)
            alloc = ALLOC_RE.search(text)
            if alloc:
                abstract = f"alloc:{method}:{len(allocations)}:{alloc.group(2)}"
                allocations.append({"method": method, "register": alloc.group(1),
                                    "abstract_type": alloc.group(2), "abstract_object": abstract,
                                    "confidence": "medium"})
                add_point(method, alloc.group(1), abstract)
                heap_objects.setdefault(abstract, {
                    "allocation_method": method,
                    "allocation_register": alloc.group(1),
                    "type": alloc.group(2),
                    "fields": {},
                    "array_elements": {},
                })
            field = FIELD_RE.search(text)
            if field:
                operation = field.group(1).lower()
                value = field.group(2)
                owner = field.group(3)
                field_name = field.group(4) or field.group(3) or "unknown_field"
                location = f"field:{field_name}"
                heap_locations.add(location)
                fields.append({"method": method, "operation": operation, "field": field_name,
                               "owner": owner, "value": value, "location": location,
                               "abstract_object": location})
                if operation.startswith(("iget", "sget")):
                    # Load every value known for the field.  The location is
                    # field-sensitive; a wildcard owner is used when object
                    # identity is unavailable in the disassembly.
                    add_point(method, value, *field_points_to.get(location, {location}))
                elif operation.startswith(("iput", "sput")):
                    field_points_to.setdefault(location, set()).update(
                        points_to_sets.get(f"{method}:{value}", {f"value:{value}"})
                    )
            array = ARRAY_RE.search(text)
            if array:
                operation = array.group(1).lower()
                value = array.group(2)
                array_register = array.group(3)
                index = array.group(4) or "*"
                abstract = f"array:{method}:{array_register or 'unknown'}:{index}"
                heap_locations.add(abstract)
                arrays.append({"method": method, "operation": operation,
                               "register": array_register or value, "value": value,
                               "index": index,
                               "abstract_object": abstract})
                if operation.startswith("aget"):
                    add_point(method, value, *array_points_to.get(abstract, {abstract}))
            if re.search(r"\breturn(?:-object|-wide)?\s+(v\d+|p\d+)", text, re.IGNORECASE):
                returned.append(re.findall(r"\breturn(?:-object|-wide)?\s+(v\d+|p\d+)", text, re.IGNORECASE)[0])
            strings.extend({"method": method, "value": value} for value in STRING_RE.findall(text))
            invoke = INVOKE_RE.search(text)
            if invoke:
                registers = REGISTER_RE.findall(invoke.group(1))
                local_calls.append({"caller": method, "text": text, "registers": registers})
                if "move-result" not in text.lower() and "return" not in text.lower():
                    last_result = set()
        local_returns[method] = set().union(*(points_to_sets.get(f"{method}:{reg}", set()) for reg in returned), last_result)
        method_summaries.append({"method": method, "return_registers": returned,
                                 "returned_points_to": sorted(local_returns[method])})
    for function in functions or []:
        if not isinstance(function, dict) or function.get("language") != "native":
            continue
        for instruction in function.get("instructions", []):
            move = NATIVE_MOVE_RE.search(str(instruction))
            if move:
                native_aliases.append({"function": function.get("name"), "from": move.group(2),
                                       "to": move.group(1), "kind": "native_register_alias",
                                       "confidence": "low"})

    # Resolve object-specific fields and array elements to a fixed point.
    # Unknown receivers use a wildcard location, preserving soundness within
    # the supported register/heap domain instead of collapsing all fields
    # with the same name into one global object.
    heap_changed = True
    while heap_changed:
        heap_changed = False
        for method, evidence in evidence_by_method.items():
            for instruction in evidence.get("instructions", []) if isinstance(evidence, dict) else []:
                text = str(instruction)
                field = FIELD_RE.search(text)
                if field:
                    operation = field.group(1).lower()
                    value = field.group(2)
                    owner = field.group(3)
                    field_name = field.group(4) or field.group(3) or "unknown_field"
                    receivers = (points_to_sets.get(f"{method}:{owner}", set())
                                 if operation.startswith(("iget", "iput")) and owner else {"static"})
                    if not receivers:
                        receivers = {"unknown_object"}
                    if operation.startswith("iput") or operation.startswith("sput"):
                        values = points_to_sets.get(f"{method}:{value}", {f"value:{value}"})
                        for receiver in receivers:
                            location = f"{receiver}:{field_name}"
                            target = object_fields.setdefault(location, set())
                            before = len(target)
                            target.update(values)
                            field_points_to.setdefault(location, set()).update(values)
                            heap_changed |= len(target) != before
                            if receiver not in {"static", "unknown_object"} and len(receivers) == 1:
                                strong_updates.append({"method": method, "location": location, "kind": "strong_update"})
                            else:
                                weak_updates.append({"method": method, "location": location, "kind": "weak_update"})
                            if receiver in heap_objects:
                                heap_objects[receiver]["fields"].setdefault(field_name, set()).update(values)
                    elif operation.startswith("iget") or operation.startswith("sget"):
                        for receiver in receivers:
                            location = f"{receiver}:{field_name}"
                            values = object_fields.get(location, {f"field:{field_name}"})
                            field_points_to.setdefault(location, set()).update(values)
                            before = len(points_to_sets.setdefault(f"{method}:{value}", set()))
                            points_to_sets[f"{method}:{value}"].update(values)
                            heap_changed |= len(points_to_sets[f"{method}:{value}"]) != before
                array = ARRAY_RE.search(text)
                if array:
                    operation = array.group(1).lower()
                    value, array_register = array.group(2), array.group(3)
                    index = array.group(4) or "*"
                    receivers = points_to_sets.get(f"{method}:{array_register}", set()) if array_register else set()
                    if not receivers:
                        receivers = {f"unknown_array:{method}:{array_register or value}"}
                    if operation.startswith("aput"):
                        values = points_to_sets.get(f"{method}:{value}", {f"value:{value}"})
                        for receiver in receivers:
                            location = f"{receiver}[{index}]"
                            target = array_elements.setdefault(location, set())
                            before = len(target)
                            target.update(values)
                            array_points_to.setdefault(location, set()).update(values)
                            heap_changed |= len(target) != before
                            if receiver in heap_objects:
                                heap_objects[receiver]["array_elements"].setdefault(index, set()).update(values)
                    elif operation.startswith("aget"):
                        for receiver in receivers:
                            location = f"{receiver}[{index}]"
                            values = array_elements.get(location, {f"array:{index}"})
                            array_points_to.setdefault(location, set()).update(values)
                            before = len(points_to_sets.setdefault(f"{method}:{value}", set()))
                            points_to_sets[f"{method}:{value}"].update(values)
                            heap_changed |= len(points_to_sets[f"{method}:{value}"]) != before
    # Object links depend only on the final field facts.  Building them here
    # avoids repeating the same scan for every instruction and every
    # fixed-point iteration.
    for source, targets in object_fields.items():
        receiver, _field_name = source.split(":", 1)
        for target in targets:
            if target.startswith("alloc:"):
                object_graph.setdefault(receiver, set()).add(target)
    # Build a finite call relation from explicit graph edges and invoke
    # evidence.  The edge relation is intentionally name-based because the
    # native backend may expose symbols without Java descriptors.
    call_pairs = {(edge.get("caller"), edge.get("callee")) for edge in (edges or [])
                  if edge.get("caller") and edge.get("callee")}
    call_targets = {}
    for caller, callee in call_pairs:
        call_targets.setdefault(caller, set()).add(callee)
    for call in local_calls:
        candidates = call_targets.get(call["caller"], ())
        if not candidates:
            unresolved_calls.append({**call, "reason": "no_callee_edge"})
        else:
            for callee in candidates:
                call["callee"] = callee
                call_sites.append({"caller": call["caller"], "callee": callee,
                                   "arguments": list(call["registers"]),
                                   "instruction": call["text"]})
                for index, register in enumerate(call["registers"]):
                    value = points_to_sets.get(f"{call['caller']}:{register}", set())
                    if value:
                        parameter_points_to.setdefault(f"{callee}:p{index}", set()).update(value)
                        context = f"{call['caller']}@{call['text']}"
                        context_parameter_points_to.setdefault(
                            f"{context}->{callee}:p{index}", set()).update(value)

    parameters_by_method = {}
    for key, values in parameter_points_to.items():
        method, parameter = key.rsplit(":", 1)
        parameters_by_method.setdefault(method, {})[parameter] = values

    # Fixed-point return propagation across the call graph.  This also lets a
    # caller receive an object returned by a callee when move-result evidence
    # is present, without requiring a complete bytecode parser.
    iterations = 0
    worklist = deque(sorted(call_pairs))
    queued = set(call_pairs)
    reverse_callers = {}
    for caller, callee in call_pairs:
        reverse_callers.setdefault(callee, set()).add(caller)
    while worklist:
        caller, callee = worklist.popleft()
        queued.discard((caller, callee))
        iterations += 1
        return_changed = False
        # Re-evaluate simple parameter-to-return moves after parameter facts
        # become available.  This is the common Java wrapper/JNI pattern and
        # avoids making the result depend on instruction ordering.
        callee_instructions = evidence_by_method.get(callee, {}).get("instructions", [])
        callee_params = parameters_by_method.get(callee, {})
        callee_text = " ".join(map(str, callee_instructions))
        for instruction in callee_instructions:
            move = MOVE_RE.search(str(instruction))
            if not move or not move.group(2):
                continue
            if not re.search(r"\breturn(?:-object|-wide)?\s+" + re.escape(move.group(1)) + r"\b",
                             callee_text, re.IGNORECASE):
                continue
            source = callee_params.get(move.group(2), set())
            if source:
                before = len(return_points_to.setdefault(callee, set()))
                return_points_to[callee].update(source)
                return_changed |= len(return_points_to[callee]) != before
        returned = return_points_to.setdefault(callee, set())
        before = len(returned)
        returned.update(local_returns.get(callee, set()))
        returned.update(parameter_points_to.get(f"{callee}:p_return", set()))
        return_changed |= len(returned) != before
        if caller in evidence_by_method:
            caller_instructions = evidence_by_method[caller].get("instructions", [])
            if any("move-result" in str(i).lower() for i in caller_instructions):
                for register in ("v0", "v1", "p0", "p1"):
                    key = f"{caller}:{register}"
                    points_to_sets.setdefault(key, set()).update(returned)
        if return_changed:
            for upstream in reverse_callers.get(callee, ()):
                pair = (upstream, callee)
                if pair not in queued:
                    worklist.append(pair)
                    queued.add(pair)

    summaries_by_method = {item["method"]: item for item in method_summaries}
    for method in evidence_by_method:
        summary = summaries_by_method[method]
        summary["parameter_points_to"] = {
            key.split(":", 1)[1]: sorted(value)
            for key, value in parameter_points_to.items() if key.startswith(method + ":")
        }
        summary["interprocedural_return_points_to"] = sorted(return_points_to.get(method, set()))

    escaped_objects = set()
    for values in return_points_to.values():
        escaped_objects.update(value for value in values if str(value).startswith("alloc:"))
    for values in parameter_points_to.values():
        escaped_objects.update(value for value in values if str(value).startswith("alloc:"))
    ownership = []
    for abstract, object_info in heap_objects.items():
        ownership.append({
            "abstract_object": abstract,
            "allocation_method": object_info.get("allocation_method"),
            "allocation_register": object_info.get("allocation_register"),
            "ownership": "escaped" if abstract in escaped_objects else "local_or_unknown",
            "field_count": len(object_info.get("fields", {})),
            "array_element_count": len(object_info.get("array_elements", {})),
        })

    return {
        "mode": "whole_graph_fixed_point_points_to",
        "domain": "allocation_site_field_and_array_sensitive",
        "converged": True,
        "iterations": iterations,
        "aliases": aliases,
        "allocations": allocations,
        "field_accesses": fields,
        "array_accesses": arrays,
        "native_register_aliases": native_aliases,
        "string_values": strings,
        "method_summaries": method_summaries,
        "points_to_sets": {key: sorted(value) for key, value in points_to_sets.items()},
        "parameter_points_to": {key: sorted(value) for key, value in parameter_points_to.items()},
        "context_parameter_points_to": {
            key: sorted(value) for key, value in context_parameter_points_to.items()
        },
        "return_points_to": {key: sorted(value) for key, value in return_points_to.items()},
        "field_points_to": {key: sorted(value) for key, value in field_points_to.items()},
        "array_points_to": {key: sorted(value) for key, value in array_points_to.items()},
        "heap_locations": sorted(heap_locations),
        "heap_objects": {
            key: {
                **value,
                "fields": {name: sorted(values) for name, values in value["fields"].items()},
                "array_elements": {name: sorted(values) for name, values in value["array_elements"].items()},
            }
            for key, value in heap_objects.items()
        },
        "object_fields": {key: sorted(value) for key, value in object_fields.items()},
        "array_elements": {key: sorted(value) for key, value in array_elements.items()},
        "object_graph": {key: sorted(value) for key, value in object_graph.items()},
        "escaped_objects": sorted(escaped_objects),
        "ownership": ownership,
        "strong_updates": strong_updates,
        "weak_updates": weak_updates,
        "call_sites": call_sites,
        "call_edges": [{"caller": caller, "callee": callee} for caller, callee in sorted(call_pairs)],
        "unresolved_calls": unresolved_calls,
        "resolved_aliases": len(aliases) + len(native_aliases),
        "resolved_points_to_sets": len(points_to_sets),
        "limitations": [
            "The finite allocation-site domain is conservative and does not model every heap mutation.",
            "Obfuscated, reflection-created, and unresolved native calls may remain unresolved.",
        ],
    }


def resolve_registered_jni(java_functions, native_functions, method_evidence=None):
    """Extend conventional JNI matching with RegisterNatives evidence."""
    method_evidence = method_evidence or {}
    records, unresolved = [], []
    native_names = [_name(item) for item in native_functions or []]
    registration_methods = [method for method, evidence in method_evidence.items()
                            if REGISTER_RE.search(" ".join(evidence.get("instructions", [])))]
    for method in registration_methods:
        strings = [value for value in STRING_RE.findall(
            " ".join(method_evidence.get(method, {}).get("instructions", []))
        ) if value]
        for java in java_functions or []:
            java_name = _name(java)
            short = java_name.split("->", 1)[-1].split("(", 1)[0]
            if short not in strings:
                continue
            native = next((name for name in native_names if name.endswith("_" + short)
                           or name.endswith("::" + short)), None)
            record = {"java": java_name, "registration_method": method,
                      "parameter_mapping": _jni_parameter_mapping(java_name,
                                                                    java if isinstance(java, dict) else {}),
                      "resolution": "RegisterNatives_method_name"}
            if native:
                record.update({"native": native, "confidence": "medium"})
                records.append(record)
            else:
                record.update({"confidence": "unresolved"})
                unresolved.append(record)
    return {"resolved": records, "unresolved": unresolved,
            "registration_methods": registration_methods,
            "statistics": {"resolved": len(records), "unresolved": len(unresolved)}}


def resolve_jni_state_bindings(jni_result, method_evidence=None, native_functions=None):
    """Bind JNI reference identities to observed field/array operations."""
    method_evidence = method_evidence or {}
    native_by_name = {_name(item): item for item in native_functions or []}
    bindings = []
    for bridge in jni_result.get("bridges", []):
        java_name, native_name = bridge.get("java"), bridge.get("native")
        if not java_name or not native_name:
            continue
        mapping = bridge.get("parameter_mapping", {})
        java_text = " ".join(method_evidence.get(java_name, {}).get("instructions", []))
        native_item = native_by_name.get(native_name, {})
        native_text = " ".join(native_item.get("instructions", [])) if isinstance(native_item, dict) else ""
        for identity in bridge.get("object_identity", []):
            if identity.get("kind") != "jni_reference_parameter":
                continue
            java_index = identity["java_index"]
            native_index = identity["native_index"]
            java_register = f"p{java_index}"
            native_registers = {f"x{native_index}", f"r{native_index}", f"a{native_index}"}
            java_fields = sorted(set(re.findall(
                rf"(?:iget|iput)[^\s]*\s+[^,\s]+,\s*{re.escape(java_register)}[^\s,]*,?\s*([^\s]+)?",
                java_text, re.IGNORECASE)))
            java_arrays = bool(re.search(
                rf"(?:aget|aput)[^\n]*\b{re.escape(java_register)}\b", java_text, re.IGNORECASE))
            native_fields = [line for line in native_text.splitlines()
                             if any(register in line for register in native_registers)]
            if java_fields or java_arrays or native_fields:
                bindings.append({
                    "identity": identity["identity"], "java": java_name, "native": native_name,
                    "java_index": java_index, "native_index": native_index,
                    "java_field_locations": java_fields,
                    "java_array_access": java_arrays,
                    "native_accesses": native_fields,
                    "evidence": "java_field_array_and_native_register_access",
                })
    return {"bindings": bindings,
            "statistics": {"binding_count": len(bindings)},
            "limitations": [
                "Native register aliases and optimized pointer arithmetic may prevent exact field matching.",
                "A binding records observed access evidence and does not prove heap equivalence.",
            ]}


def resolve_jni_value_transfers(jni_result):
    """Create explicit symbolic value transfers across each JNI bridge."""
    transfers = []
    for bridge in jni_result.get("bridges", []):
        java_name, native_name = bridge.get("java"), bridge.get("native")
        if not java_name or not native_name:
            continue
        mapping = bridge.get("parameter_mapping", {})
        for item in mapping.get("parameters", []):
            if item.get("role") != "java_parameter":
                continue
            transfers.append({
                "java": java_name, "native": native_name,
                "direction": "java_to_native", "kind": "parameter",
                "java_index": item.get("java_index"), "native_index": item.get("native_index"),
                "descriptor": item.get("descriptor"),
                "value_token": f"jni:{java_name}:arg{item.get('java_index')}",
                "evidence": "jni_parameter_mapping",
            })
        returned = mapping.get("return", {})
        if returned.get("descriptor") and returned.get("descriptor") != "V":
            transfers.append({
                "java": java_name, "native": native_name,
                "direction": "native_to_java", "kind": "return",
                "java_index": None, "native_index": "return",
                "descriptor": returned.get("descriptor"),
                "value_token": f"jni:{java_name}:return",
                "evidence": "jni_return_mapping",
            })
    return {"transfers": transfers,
            "statistics": {"transfer_count": len(transfers)},
            "status": "symbolic_value_transfer",
            "limitations": [
                "Transfer tokens represent parameter/return identity, not concrete bytes.",
                "Native memory transformations require recovered instruction semantics.",
            ]}


def summarize_native_side_effects(functions):
    """Summarize observable native effects from recovered instructions."""
    records = []
    effect_map = {
        "read": "memory_input", "recv": "network_input", "recvfrom": "network_input",
        "write": "memory_output", "send": "network_output", "sendto": "network_output",
        "open": "file_open", "openat": "file_open", "close": "file_close",
        "ioctl": "device_control", "mmap": "memory_mapping", "munmap": "memory_unmapping",
        "connect": "network_connect", "socket": "socket_create", "execve": "process_execution",
        "fork": "process_creation", "clone": "thread_or_process_creation", "kill": "signal_delivery",
        "unlink": "file_delete", "rename": "file_rename", "dlsym": "dynamic_symbol_lookup",
    }
    for function in functions or []:
        name = _name(function)
        instructions = function.get("instructions", []) if isinstance(function, dict) else []
        text = " ".join(str(value) for value in instructions)
        operations = sorted(set(match.lower() for match in NATIVE_OPERATION_RE.findall(text)))
        if not operations:
            continue
        records.append({
            "function": name,
            "effects": [{"operation": operation, "effect": effect_map.get(operation, "native_side_effect")}
                         for operation in operations],
            "evidence": "recovered_instruction_or_symbol_text",
            "confidence": "heuristic",
        })
    return {"functions": records,
            "statistics": {"function_count": len(records),
                           "effect_count": sum(len(item["effects"]) for item in records)},
            "limitations": [
                "The summary identifies likely effects but does not model exact arguments or results.",
                "Indirect calls and stripped operations may be absent.",
            ]}


def resolve_indirect_calls(functions, edges):
    """Record indirect call sites and conservative symbol candidates."""
    known = sorted({_name(function) for function in functions or [] if _name(function)})
    direct_pairs = {(edge.get("caller"), edge.get("callee")) for edge in edges or []}
    records = []
    for function in functions or []:
        caller = _name(function)
        instructions = function.get("instructions", []) if isinstance(function, dict) else []
        for instruction in instructions:
            text = str(instruction)
            if not re.search(r"\b(?:blr|jalr|call\s*\*|call\s*\[|icall|invoke-virtual|invoke-interface)\b", text, re.IGNORECASE):
                continue
            register = next(iter(re.findall(r"\b(?:x|r|w)\d+\b", text, re.IGNORECASE)), None)
            candidates = [name for name in known if name in text and (caller, name) not in direct_pairs]
            records.append({"caller": caller, "site": text, "register": register,
                            "candidate_targets": candidates,
                            "resolution": "symbol_text_candidate" if candidates else "unresolved",
                            "confidence": "low" if candidates else "unresolved"})
    return {"calls": records,
            "statistics": {"indirect_call_count": len(records),
                           "resolved_candidate_count": sum(bool(x["candidate_targets"]) for x in records)},
            "limitations": [
                "Register points-to sets and virtual dispatch targets may remain incomplete.",
            ]}


def resolve_dispatch_targets(functions, edges):
    """Resolve candidate virtual/interface/function-pointer targets."""
    names = sorted({_name(function) for function in functions or [] if _name(function)})
    records = []
    for function in functions or []:
        caller = _name(function)
        instructions = function.get("instructions", []) if isinstance(function, dict) else []
        for instruction in instructions:
            text = str(instruction)
            if not re.search(r"invoke-(?:virtual|interface|super)|(?:blr|jalr|call\s*\*)", text, re.I):
                continue
            method_match = re.search(r"->([A-Za-z_$<>][\w$<>]*)", text)
            method = method_match.group(1) if method_match else None
            candidates = [name for name in names if method and re.search(
                rf"(?:->|::|\.){re.escape(method)}(?:\(|$)", name)]
            records.append({"caller": caller, "instruction": text, "method": method,
                            "candidate_targets": candidates,
                            "resolution": "name_and_signature_candidates" if candidates else "unresolved",
                            "confidence": "medium" if candidates else "unresolved"})
    hierarchy = resolve_class_hierarchy(functions, edges)
    for record in records:
        method = record.get("method")
        if not method:
            continue
        record["hierarchy_candidates"] = [item["target"] for item in hierarchy["method_resolution"]
                                          if item.get("method") == method]
        if record["hierarchy_candidates"]:
            record["candidate_targets"] = sorted(set(record["candidate_targets"]) |
                                                   set(record["hierarchy_candidates"]))
            record["resolution"] = "hierarchy_and_signature_candidates"
            record["confidence"] = "medium"
    return {"calls": records,
            "statistics": {"dispatch_site_count": len(records),
                           "resolved_candidate_count": sum(bool(x["candidate_targets"]) for x in records)},
            "hierarchy": hierarchy,
            "limitations": ["Runtime receiver types and dynamically generated classes remain unknown."]}


def resolve_class_hierarchy(functions, edges):
    """Recover class inheritance/interfaces and resolve dispatch by hierarchy.

    The resolver accepts common DEX names (``Lpkg/Child;->method``), Java
    dotted names, and native C++ scopes.  It deliberately keeps all valid
    subtype candidates instead of selecting one unsound target.
    """
    names = [_name(item) for item in functions or [] if _name(item)]
    classes = {}
    relations = []
    for function in functions or []:
        name = _name(function)
        owner = name.split("->", 1)[0] if "->" in name else name.rsplit(".", 1)[0] if "." in name else ""
        owner = owner.strip("L;").replace("/", ".")
        if owner:
            classes.setdefault(owner, {"name": owner, "bases": set(), "interfaces": set()})
        text = " ".join(str(x) for x in (function.get("instructions", []) if isinstance(function, dict) else []))
        for match in re.finditer(r"(?:extends|implements|super|base)\s+([\w/$.;]+)", text, re.I):
            base = match.group(1).strip("L;").replace("/", ".")
            if owner and base:
                classes[owner]["bases"].add(base)
                relations.append({"child": owner, "parent": base, "kind": "declared"})
    for edge in edges or []:
        if str(edge.get("kind", "")).lower() not in {"inherits", "extends", "implements", "subclass"}:
            continue
        child = str(edge.get("caller", "")).strip("L;").replace("/", ".")
        parent = str(edge.get("callee", "")).strip("L;").replace("/", ".")
        if child and parent:
            classes.setdefault(child, {"name": child, "bases": set(), "interfaces": set()})["bases"].add(parent)
            relations.append({"child": child, "parent": parent, "kind": edge.get("kind", "hierarchy")})
    descendants = {name: set() for name in classes}
    changed = True
    while changed:
        changed = False
        for child, info in classes.items():
            for base in info["bases"]:
                targets = descendants.setdefault(base, set()) | {child} | descendants.get(child, set())
                if not targets <= descendants.setdefault(base, set()):
                    descendants[base].update(targets)
                    changed = True
    methods = []
    for name in names:
        if "->" not in name and "." not in name:
            continue
        owner = name.split("->", 1)[0] if "->" in name else name.rsplit(".", 1)[0]
        method = name.rsplit("->", 1)[-1] if "->" in name else name.rsplit(".", 1)[-1]
        normalized_owner = owner.strip("L;").replace("/", ".")
        for subtype in sorted(descendants.get(normalized_owner, set())):
            candidate = next((item for item in names if item.split("->", 1)[0].strip("L;").replace("/", ".") == subtype
                              and item.rsplit("->", 1)[-1] == method), None)
            if candidate:
                methods.append({"declaring_class": normalized_owner, "subtype": subtype,
                                "method": method, "target": candidate})
    return {"classes": [{"name": key, "bases": sorted(value["bases"]),
                         "descendants": sorted(descendants.get(key, set()))}
                        for key, value in sorted(classes.items())],
            "relations": relations, "method_resolution": methods,
            "mode": "transitive_class_hierarchy_resolution"}


def summarize_cross_language_flow(paths, jni_result, jni_values):
    """Summarize source/sink paths that cross a Java/native boundary."""
    bridges = {(item.get("java"), item.get("native")) for item in jni_result.get("bridges", [])}
    transfers = jni_values.get("transfers", [])
    summaries = []
    for path in paths or []:
        nodes = path.get("nodes", [])
        crossings = []
        for index in range(len(nodes) - 1):
            pair = (nodes[index], nodes[index + 1])
            reverse = (pair[1], pair[0])
            if pair in bridges or reverse in bridges:
                crossings.append({"from": pair[0], "to": pair[1],
                                  "direction": "java_to_native" if pair in bridges else "native_to_java"})
        if crossings:
            summaries.append({
                "source": path.get("source", {}).get("symbol"),
                "sink": path.get("sink", {}).get("symbol"),
                "nodes": nodes,
                "jni_crossings": crossings,
                "value_transfers": [item for item in transfers
                                    if item.get("java") in nodes or item.get("native") in nodes],
                "status": "cross_language_candidate",
                "proof": False,
            })
    return {"paths": summaries,
            "statistics": {"cross_language_path_count": len(summaries)},
            "limitations": [
                "This is a symbolic cross-language candidate summary, not a byte-level taint proof.",
                "Native transformations and runtime-only dispatch remain unresolved.",
            ]}


def infer_buffer_string_flow(method_evidence=None, functions=None):
    """Track symbolic string/buffer tokens and length operations."""
    method_evidence = method_evidence or {}
    records = []
    for function in functions or []:
        name = _name(function)
        instructions = function.get("instructions", []) if isinstance(function, dict) else []
        if name in method_evidence and method_evidence[name].get("instructions"):
            instructions = method_evidence[name]["instructions"]
        for index, instruction in enumerate(instructions):
            text = str(instruction)
            literals = STRING_RE.findall(text)
            buffer_match = BUFFER_RE.search(text)
            length_match = LENGTH_RE.search(text)
            if not (literals or buffer_match or length_match):
                continue
            token = f"value:{name}:{index}"
            record = {"function": name, "instruction": text, "value_token": token,
                      "strings": literals, "buffer_operation": buffer_match.group(0) if buffer_match else None,
                      "length_operation": length_match.group(0) if length_match else None,
                      "evidence": "instruction_pattern"}
            if buffer_match:
                record["buffer_role"] = "producer" if re.search(
                    r"malloc|calloc|realloc|NewByteArray|GetByteArrayElements|read|recv", buffer_match.group(0), re.I
                ) else "transformer"
            records.append(record)
    return {"values": records,
            "statistics": {"value_record_count": len(records),
                           "string_count": sum(bool(x["strings"]) for x in records),
                           "buffer_count": sum(bool(x["buffer_operation"]) for x in records),
                           "length_count": sum(bool(x["length_operation"]) for x in records)},
            "status": "symbolic_buffer_and_string_flow",
            "limitations": ["Register-level aliasing and native memory contents remain abstract."]}


def propagate_constants(method_evidence=None, functions=None):
    """Propagate bounded string/integer constants through common moves."""
    method_evidence = method_evidence or {}
    results = []
    items = list(functions or [])
    known_names = {_name(function) for function in items}
    items.extend({"name": name} for name in method_evidence if name not in known_names)
    for function in items:
        name = _name(function)
        instructions = method_evidence.get(name, {}).get("instructions", [])
        if not instructions and isinstance(function, dict):
            instructions = function.get("instructions", [])
        constants, returned = {}, []
        for instruction in instructions:
            text = str(instruction)
            match = re.search(r"(?:const-string|const-string/jumbo)\s+(\w+),\s*\"([^\"]*)\"", text, re.I)
            if match:
                constants[match.group(1)] = match.group(2)
                continue
            match = re.search(r"(?:move|move-object)\s+(\w+),\s*(\w+)", text, re.I)
            if match and match.group(2) in constants:
                constants[match.group(1)] = constants[match.group(2)]
                continue
            match = re.search(r"(?:StringBuilder|concat|append)[^\"]*\"([^\"]*)\"", text, re.I)
            if match:
                destination = re.search(r"\b(v\d+|p\d+)\b", text, re.I)
                if destination:
                    constants[destination.group(1)] = match.group(1)
            match = re.search(r"return(?:-object)?\s+(\w+)", text, re.I)
            if match and match.group(1) in constants:
                returned.append(constants[match.group(1)])
        if constants or returned:
            results.append({"function": name, "constants": constants,
                            "returned_constants": returned,
                            "evidence": "bounded_constant_propagation"})
    return {"functions": results,
            "statistics": {"function_count": len(results),
                           "constant_count": sum(len(x["constants"]) for x in results)},
            "limitations": ["Opaque reflection, encryption, and runtime input values remain unknown."]}


def analyze_byte_ranges(paths=None, method_evidence=None, functions=None, jni_values=None):
    """Propagate abstract byte ranges through supported Java/native operations.

    A range is ``[token, offset, length]``.  Unknown lengths and pointer
    arithmetic are retained as unresolved ranges rather than silently dropped.
    """
    evidence = method_evidence or {}
    functions = functions or []
    function_map = {_name(item): item for item in functions}
    jni_values = jni_values or {"transfers": []}

    def ranges_for(value_map, register):
        return [dict(item) for item in value_map.get(register, [])]

    def add_range(value_map, register, token, offset=0, length=None, origin=None):
        record = {
            "token": token, "offset": offset, "length": length,
            "origin": origin or token,
        }
        bucket = value_map.setdefault(register, [])
        if record not in bucket:
            bucket.append(record)

    def pointer_location(expression, registers):
        """Return a canonical stack/heap location and pointer offset."""
        match = POINTER_EXPR_RE.search(str(expression or ""))
        if not match:
            return None, 0
        base = match.group("base") or match.group("reg")
        offset = int(match.group("offset"), 0) if match.group("offset") else 0
        if match.group("op") == "-":
            offset = -offset
        if base in {"sp", "fp"}:
            return f"stack:{base}", offset
        aliases = registers.get(base, [])
        if aliases:
            return f"heap:{base}", offset
        return f"pointer:{base}", offset

    def shifted_ranges(items, delta):
        shifted = []
        for item in items:
            value = dict(item)
            value["offset"] = (value.get("offset") or 0) + delta
            shifted.append(value)
        return shifted

    def parse_args(argument_text):
        return REGISTER_TOKEN_RE.findall(argument_text or "")

    summaries = []
    for path in paths or []:
        nodes = path.get("nodes", [])
        source = path.get("source", {}).get("symbol") or (nodes[0] if nodes else "unknown_source")
        sink = path.get("sink", {}).get("symbol") or (nodes[-1] if nodes else "unknown_sink")
        registers, memory, fields, arrays = {}, {}, {}, {}
        traces, sink_ranges, unresolved = [], [], []
        source_token = f"bytes:{source}"
        # A source is not assumed to reside in an arbitrary register.  It is
        # introduced only by a source-return transfer or an explicit source
        # parameter in the recovered instruction stream.
        source_return_pending = False
        for node in nodes:
            instructions = evidence.get(node, {}).get("instructions", []) if isinstance(evidence.get(node, {}), dict) else []
            if not instructions and isinstance(function_map.get(node), dict):
                instructions = function_map[node].get("instructions", [])
            node_trace = []
            for instruction in instructions or []:
                text = str(instruction)
                lower = text.lower()
                registers_in_text = REGISTER_TOKEN_RE.findall(text)
                moved = re.search(r"\b(?:move(?:-object)?|mov|lea)\s+(\w+),\s*(\w+)", text, re.I)
                if moved:
                    copied = ranges_for(registers, moved.group(2))
                    if copied:
                        registers[moved.group(1)] = copied
                        node_trace.append({"instruction": text, "kind": "byte_alias",
                                           "destination": moved.group(1), "source": moved.group(2),
                                           "ranges": copied})

                move_result = MOVE_RESULT_RE.search(text)
                if move_result and source_return_pending:
                    add_range(registers, move_result.group(1), source_token, 0, None, "source_return")
                    source_return_pending = False
                    node_trace.append({"instruction": text, "kind": "source_return_bytes",
                                       "register": move_result.group(1)})
                if re.search(r"\b(?:return-object|return)\b", lower) and node == nodes[0]:
                    source_return_pending = True

                # ARM/x86 load/store forms.  Stack slots are distinct from
                # heap locations; offsets are carried through copies.
                memory_op = re.search(r"\b(?:ldr|ldrb|ldrh|str|strb|strh|mov\s+\w+,\s*\[)\s+(.+)", text, re.I)
                if memory_op and "[" in text:
                    tokens = REGISTER_TOKEN_RE.findall(text)
                    location, offset = pointer_location(text, registers)
                    if location and tokens:
                        register = tokens[0]
                        if re.match(r"\s*(?:str|strb|strh)\b", text, re.I) or text.lower().find("[" ) < text.lower().find(register):
                            stored = ranges_for(registers, register)
                            if stored:
                                memory[f"{location}+{offset}"] = shifted_ranges(stored, offset)
                        else:
                            loaded = memory.get(f"{location}+{offset}", [])
                            if loaded:
                                registers[register] = [dict(item) for item in loaded]
                        node_trace.append({"instruction": text, "kind": "memory_access",
                                           "location": location, "offset": offset,
                                           "ranges": memory.get(f"{location}+{offset}", [])})

                string_match = re.search(r"(?:const-string|NewStringUTF)\s+(\w+)[,\s]+\"([^\"]*)\"", text, re.I)
                if string_match:
                    value = string_match.group(2).encode("utf-8")
                    add_range(registers, string_match.group(1),
                              f"literal:{node}:{string_match.group(2)}", 0, len(value), "literal")
                    node_trace.append({"instruction": text, "kind": "literal_bytes",
                                       "register": string_match.group(1), "length": len(value)})

                field = FIELD_RE.search(text)
                if field:
                    operation, value, owner = field.group(1).lower(), field.group(2), field.group(3) or "static"
                    field_name = field.group(4) or field.group(3) or "unknown_field"
                    location = f"{node}:{owner}:{field_name}"
                    if operation.startswith(("iput", "sput")):
                        fields[location] = ranges_for(registers, value)
                    elif operation.startswith(("iget", "sget")):
                        registers[value] = [dict(item) for item in fields.get(location, [])]
                    node_trace.append({"instruction": text, "kind": "field_bytes",
                                       "location": location, "ranges": fields.get(location, [])})

                array = ARRAY_RE.search(text)
                if array:
                    operation, value, owner = array.group(1).lower(), array.group(2), array.group(3) or "unknown"
                    index = array.group(4) or "*"
                    location = f"{node}:{owner}[{index}]"
                    if operation.startswith("aput"):
                        arrays[location] = ranges_for(registers, value)
                    elif operation.startswith("aget"):
                        registers[value] = [dict(item) for item in arrays.get(location, [])]
                    node_trace.append({"instruction": text, "kind": "array_bytes",
                                       "location": location, "ranges": arrays.get(location, [])})

                call = BYTE_CALL_RE.search(text)
                if call:
                    operation = call.group(1).lower()
                    arguments = parse_args(call.group(2) or call.group(3))
                    if operation in {"read", "recv", "recvfrom"}:
                        destination = arguments[1] if len(arguments) > 1 else (registers_in_text[0] if registers_in_text else None)
                        length = arguments[2] if len(arguments) > 2 else None
                        if destination:
                            add_range(registers, destination, f"external:{node}:{operation}", 0, length, "external_input")
                            node_trace.append({"instruction": text, "kind": "byte_source",
                                               "operation": operation, "buffer": destination, "length": length})
                    elif operation in {"memcpy", "memmove"}:
                        destination = arguments[0] if arguments else None
                        source_register = arguments[1] if len(arguments) > 1 else None
                        length = arguments[2] if len(arguments) > 2 else None
                        if destination and source_register:
                            copied = ranges_for(registers, source_register)
                            registers[destination] = [dict(item, length=length or item.get("length")) for item in copied]
                            node_trace.append({"instruction": text, "kind": "byte_copy",
                                               "operation": operation, "destination": destination,
                                               "source": source_register, "length": length, "ranges": copied})
                        else:
                            unresolved.append({"node": node, "instruction": text, "reason": "copy_arguments_unresolved"})
                    elif operation in {"getstringutfchars", "getstringchars", "getbytearrayelements", "getprimitivearraycritical"}:
                        destination = registers_in_text[-1] if registers_in_text else None
                        if destination:
                            add_range(registers, destination, f"jni:{node}:reference", 0, None, "jni_reference")
                            node_trace.append({"instruction": text, "kind": "jni_bytes",
                                               "operation": operation, "destination": destination})
                    elif operation in {"send", "sendto"}:
                        buffer = arguments[1] if len(arguments) > 1 else (registers_in_text[1] if len(registers_in_text) > 1 else None)
                        if buffer:
                            sink_ranges.extend(ranges_for(registers, buffer))
                        node_trace.append({"instruction": text, "kind": "byte_sink",
                                           "operation": operation, "buffer": buffer,
                                           "ranges": ranges_for(registers, buffer) if buffer else []})
                # Explicit pointer arithmetic preserves provenance and makes
                # exact offsets available to downstream consumers.
                arithmetic = re.search(r"\b(?:add|sub|addi|subi|addiu)\s+(\w+),\s*(\w+),\s*(0x[0-9a-f]+|\d+)", text, re.I)
                if arithmetic:
                    destination, base, amount = arithmetic.groups()
                    delta = int(amount, 0)
                    if re.search(r"\b(?:sub|subi)\b", text, re.I):
                        delta = -delta
                    registers[destination] = shifted_ranges(ranges_for(registers, base), delta)
                    if not registers[destination]:
                        unresolved.append({"node": node, "instruction": text, "reason": "pointer_base_unresolved"})
                    node_trace.append({"instruction": text, "kind": "pointer_arithmetic",
                                       "destination": destination, "base": base, "offset": delta,
                                       "ranges": registers[destination]})
                if re.search(r"\b(?:send|sendto|write|fwrite|encrypt|upload|transmit)\b", lower):
                    for register in registers_in_text:
                        sink_ranges.extend(ranges_for(registers, register))
            traces.append({"node": node, "instructions": node_trace})
        # A sink instruction can be recognized both by the operation parser
        # and the generic sink fallback; retain one record per concrete range.
        unique_sink_ranges = []
        for item in sink_ranges:
            if item not in unique_sink_ranges:
                unique_sink_ranges.append(item)
        summaries.append({
            "source": source, "sink": sink, "nodes": nodes,
            "byte_ranges": unique_sink_ranges, "trace": traces,
            "unresolved": unresolved,
            "status": "byte_range_candidate" if sink_ranges else "byte_range_not_proven",
            "proof": False,
        })
    return {"paths": summaries,
            "statistics": {"path_count": len(summaries),
                           "paths_with_byte_ranges": sum(bool(item["byte_ranges"]) for item in summaries),
                           "unresolved_count": sum(len(item["unresolved"]) for item in summaries)},
            "mode": "abstract_byte_range_flow",
            "limitations": [
                "Unresolved pointer bases and opaque native instructions remain unresolved.",
                "Ranges are abstract provenance facts, not concrete runtime bytes.",
            ]}


def _legacy_resolve_icc(manifest, static_features, method_evidence=None):
    """Legacy ICC resolver retained for compatibility with old callers."""
    components = (manifest or {}).get("components", [])
    operations = []
    for operation in static_features.get("icc", {}).get("operations", []):
        method = operation.get("method", "")
        evidence = method_evidence.get(method, {}) if isinstance(method_evidence, dict) else {}
        text = " ".join(evidence.get("instructions", []))
        extras = sorted(set(re.findall(r"(?:putExtra|get[A-Za-z]*Extra)\s*[^\"]*\"([^\"]+)", text)))
        actions = sorted(set(re.findall(r"(?:setAction|addAction)\s*[^\"]*\"([^\"]+)\"", text)))
        role = operation.get("role", "")
        wanted_types = {"activity"} if "activity" in role else {"service"} if "service" in role else {"receiver"} if "broadcast" in role else {"provider"} if "provider" in role else {"activity", "service", "receiver", "provider"}
        candidates = [component for component in components
                      if component.get("type") in wanted_types and
                      (not actions or set(actions) & set(component.get("intent_actions", [])))]
        operations.append({**operation, "extra_keys": extras,
                           "intent_actions": actions,
                           "component_candidates": candidates,
                           "resolution": "manifest_and_api_context" if candidates else "api_context_only"})
    return {"operations": operations, "manifest_component_count": len(components),
            "resolved_target_count": sum(bool(item.get("component_candidates")) for item in operations),
            "limitations": ["Intent action and dynamic component values may remain unresolved."]}


def resolve_icc(manifest, static_features, method_evidence=None):
    """Resolve explicit, implicit, and atypical ICC relationships."""
    components = (manifest or {}).get("components", [])
    operations, atypical_links, unresolved = [], [], []

    def normalize_name(value):
        value = str(value or "").strip().strip('"').replace("/", ".")
        if value.startswith("L") and ";" in value:
            value = value[1:].split(";", 1)[0].replace("/", ".")
        return value.lstrip(".")

    for operation in static_features.get("icc", {}).get("operations", []):
        method = operation.get("method", "")
        evidence = method_evidence.get(method, {}) if isinstance(method_evidence, dict) else {}
        text = " ".join(evidence.get("instructions", []))
        lower = text.lower()
        literals = STRING_RE.findall(text)
        extras = sorted(set(re.findall(r"(?:put[A-Za-z]*Extra|get[A-Za-z]*Extra)\s*[^\"]*\"([^\"]+)\"", text)))
        actions = sorted(set(re.findall(r"(?:setAction|addAction)\s*[^\"]*\"([^\"]+)\"", text)))
        categories = sorted(set(re.findall(r"addCategory\s*[^\"]*\"([^\"]+)\"", text)))
        explicit_targets = sorted(set(normalize_name(value) for value in re.findall(
            r"(?:setComponent|setClass|setClassName|setComponentName)\s*[^\"]*\"([^\"]+)\"", text)))
        extra_values = sorted(set(re.findall(
            r"(?:put[A-Za-z]*Extra)\s*[^\"]*\"([^\"]+)\"[^\"]*\"([^\"]+)\"", text)))
        dynamic_target = bool(re.search(r"(?:setComponent|setClass|setClassName|setComponentName)", text, re.IGNORECASE)) and not explicit_targets
        role = operation.get("role", "")
        wanted_types = {"activity"} if "activity" in role else {"service"} if "service" in role else {"receiver"} if "broadcast" in role else {"provider"} if "provider" in role else {"activity", "service", "receiver", "provider"}
        candidates = []
        for component in components:
            if component.get("type") not in wanted_types:
                continue
            name = normalize_name(component.get("name", ""))
            explicit_match = any(target == name or target.endswith("." + name) or name.endswith("." + target)
                                 for target in explicit_targets)
            action_match = bool(set(actions) & set(component.get("intent_actions", []))) if actions else True
            category_match = bool(set(categories) & set(component.get("intent_categories", []))) if categories else True
            if (explicit_targets and explicit_match) or (not explicit_targets and action_match and category_match):
                candidates.append({**component, "match": "explicit_component" if explicit_match else "implicit_action",
                                   "exported_reachable": component.get("exported") is True,
                                   "required_permission": component.get("permission")})
        atypical = []
        if "transact" in lower or "binder" in lower:
            atypical.append("binder_transaction")
        if "contentresolver" in lower or "contentprovider" in lower or "provider" in role:
            atypical.append("content_provider")
        if "pendingintent" in lower:
            atypical.append("pending_intent")
        if "startforegroundservice" in lower or "bindservice" in lower:
            atypical.append("service_binding")
        if atypical:
            atypical_links.append({"method": method, "links": sorted(set(atypical)),
                                   "literal_values": literals, "resolution": "api_evidence"})
        if dynamic_target:
            unresolved.append({"method": method, "kind": "dynamic_component_target",
                               "resolution": "unresolved", "evidence": text})
        resolution = ("explicit_component" if explicit_targets and candidates else
                      "implicit_action" if candidates and actions else
                      "manifest_type_candidates" if candidates else
                      "dynamic_target_unresolved" if dynamic_target else "api_context_only")
        operations.append({**operation, "extra_keys": extras,
                           "extra_values": [{"key": key, "value": value} for key, value in extra_values],
                           "intent_actions": actions, "intent_categories": categories,
                           "explicit_targets": explicit_targets, "dynamic_target": dynamic_target,
                           "component_candidates": candidates, "atypical_links": sorted(set(atypical)),
                           "resolution": resolution,
                           "confidence": "high" if explicit_targets and candidates else "medium" if candidates else "low"})
    return {"operations": operations, "manifest_component_count": len(components),
            "resolved_target_count": sum(bool(item.get("component_candidates")) for item in operations),
            "unresolved_count": len(unresolved), "unresolved": unresolved,
            "atypical_links": atypical_links,
            "statistics": {"operations": len(operations), "resolved": sum(bool(item.get("component_candidates")) for item in operations),
                           "unresolved": len(unresolved), "atypical": len(atypical_links)},
            "limitations": ["Runtime-computed component names and values remain unresolved when no literal evidence is available."]}


def resolve_intent_extras(method_evidence=None, edges=None):
    """Resolve intent/Bundle extra keys and propagate them across calls."""
    evidence = method_evidence or {}
    writes, reads, unresolved = [], [], []
    extra_re = re.compile(r"\b(put[A-Za-z]*Extra|put[A-Za-z]*|get[A-Za-z]*Extra|get[A-Za-z]*)\b", re.IGNORECASE)
    for method, record in evidence.items():
        instructions = record.get("instructions", []) if isinstance(record, dict) else []
        for instruction in instructions:
            text = str(instruction)
            match = extra_re.search(text)
            if not match or not re.search(r"Extra|Bundle|Intent", text, re.IGNORECASE):
                continue
            operation = match.group(1)
            literals = STRING_RE.findall(text)
            registers = REGISTER_RE.findall(text)
            key = literals[0] if literals else None
            value = literals[1] if len(literals) > 1 else (registers[-1] if registers else None)
            record_out = {"method": method, "operation": operation, "instruction": text,
                          "key": key, "value": value, "value_kind": "literal" if len(literals) > 1 else "register" if value else "unknown"}
            if key is None:
                unresolved.append({**record_out, "reason": "dynamic_extra_key"})
                continue
            if operation.lower().startswith("put"):
                writes.append(record_out)
            else:
                reads.append(record_out)

    adjacency = {}
    for edge in edges or []:
        caller, callee = edge.get("caller"), edge.get("callee")
        if caller and callee:
            adjacency.setdefault(caller, set()).add(callee)

    @lru_cache(maxsize=None)
    def reachable(left, right):
        if left == right:
            return True
        seen, queue = {left}, deque([left])
        while queue:
            current = queue.popleft()
            for target in adjacency.get(current, set()):
                if target == right:
                    return True
                if target not in seen:
                    seen.add(target)
                    queue.append(target)
        return False

    flows = []
    for write in writes:
        for read in reads:
            if write["key"] != read["key"]:
                continue
            connected = reachable(write["method"], read["method"]) or reachable(read["method"], write["method"])
            if connected:
                flows.append({"key": write["key"], "writer": write["method"], "reader": read["method"],
                              "write": write, "read": read, "resolution": "call_graph_key_match",
                              "confidence": "high" if write["method"] == read["method"] else "medium"})
    return {"writes": writes, "reads": reads, "flows": flows, "unresolved": unresolved,
            "statistics": {"writes": len(writes), "reads": len(reads), "flows": len(flows),
                           "unresolved": len(unresolved), "keys": len({item["key"] for item in writes + reads})},
            "mode": "interprocedural_intent_extra_key_value_resolution",
            "limitations": ["Computed keys and opaque serialization remain unresolved without runtime values."]}


def _legacy_resolve_lifecycle(static_features, manifest, java_functions=None):
    """Legacy lifecycle resolver retained for compatibility."""
    components = (manifest or {}).get("components", [])
    records = []
    for callback in static_features.get("lifecycle", {}).get("callbacks", []):
        method = callback.get("method", "")
        owner = method.split("->", 1)[0].lstrip("L").split(";", 1)[0].replace("/", ".")
        normalized_owner = owner.lstrip(".")
        def component_name(component):
            value = str(component.get("name", "")).lstrip("L").split(";", 1)[0]
            return value.lstrip(".").replace("/", ".")
        candidates = [component for component in components
                      if component_name(component) in normalized_owner or
                      normalized_owner.endswith(component_name(component))]
        records.append({**callback, "owner_class": owner, "component_candidates": candidates,
                        "resolution": "manifest_class_match" if candidates else "callback_only"})
    return {"callbacks": records,
            "resolved_component_callbacks": sum(bool(item.get("component_candidates")) for item in records)}


def resolve_lifecycle(static_features, manifest, java_functions=None):
    """Build a component-aware lifecycle model and transition graph."""
    components = (manifest or {}).get("components", [])
    callbacks = static_features.get("lifecycle", {}).get("callbacks", [])
    order = {
        "component_initialization": 10, "component_start": 20,
        "service_command": 30, "broadcast_receive": 30, "service_bind": 30,
        "provider_query": 30, "provider_insert": 30, "provider_update": 30,
        "provider_delete": 30, "activity_result": 40, "service_unbind": 50,
    }

    def callback_owner(method):
        return _normalize_class_name(str(method).split("->", 1)[0])

    records, unresolved = [], []
    for callback in callbacks:
        method = callback.get("method", "")
        owner = callback_owner(method)
        candidates = []
        for component in components:
            component_value = _normalize_class_name(component.get("name", ""))
            if component_value and (owner == component_value or owner.endswith("." + component_value)):
                candidates.append({**component, "match": "manifest_class_match",
                                   "entrypoint": callback.get("role"),
                                   "exported_reachable": component.get("exported") is True,
                                   "required_permission": component.get("permission")})
        record = {**callback, "owner_class": owner, "component_candidates": candidates,
                  "lifecycle_order": order.get(callback.get("role"), 999),
                  "resolution": "manifest_class_match" if candidates else "callback_only",
                  "confidence": "high" if candidates else "low"}
        records.append(record)
        if not candidates:
            unresolved.append({"method": method, "owner_class": owner, "reason": "component_not_in_manifest"})

    by_component = {}
    for record in records:
        for component in record.get("component_candidates", []):
            by_component.setdefault(_normalize_class_name(component.get("name")), []).append(record)
    transitions = []
    entry_points = []
    for component_name, component_records in by_component.items():
        ordered = sorted(component_records, key=lambda item: (item["lifecycle_order"], item.get("method", "")))
        if ordered:
            entry_points.append({"component": component_name, "method": ordered[0].get("method"),
                                 "role": ordered[0].get("role"), "exported": ordered[0].get("component_candidates", [{}])[0].get("exported")})
        for previous, current in zip(ordered, ordered[1:]):
            transitions.append({"component": component_name, "caller": previous.get("method"),
                                "callee": current.get("method"), "kind": "lifecycle_transition",
                                "from_role": previous.get("role"), "to_role": current.get("role")})
    return {"callbacks": records, "entry_points": entry_points, "transitions": transitions,
            "unresolved": unresolved, "resolved_component_callbacks": len(records) - len(unresolved),
            "statistics": {"callbacks": len(records), "resolved": len(records) - len(unresolved),
                           "unresolved": len(unresolved), "components": len(by_component),
                           "transitions": len(transitions)},
            "mode": "manifest_component_lifecycle_model",
            "limitations": ["Framework-invoked callbacks absent from recovered method evidence remain unresolved."]}


def _legacy_resolve_reflection_and_loading(method_evidence=None, functions=None):
    """Legacy reflection/loading resolver retained for compatibility."""
    reflection, loading = [], []
    function_names = [_name(item) for item in functions or []]
    for method, evidence in (method_evidence or {}).items():
        text = " ".join(evidence.get("instructions", [])) if isinstance(evidence, dict) else ""
        values = STRING_RE.findall(text)
        if REFLECTION_RE.search(text):
            candidates = [name for name in function_names if any(value in name for value in values)]
            reflection.append({"method": method, "literal_targets": values,
                               "target_candidates": candidates,
                               "resolved": bool(candidates), "confidence": "high" if candidates else "low"})
        if LOAD_RE.search(text):
            candidates = [name for name in function_names if any(value in name for value in values)]
            loading.append({"method": method, "library_literals": values,
                            "target_candidates": candidates,
                            "resolved": bool(candidates), "confidence": "medium" if candidates else "low"})
    return {"reflection": {"uses": reflection, "resolved_count": sum(x["resolved"] for x in reflection)},
            "dynamic_loading": {"uses": loading, "resolved_count": sum(x["resolved"] for x in loading)}}


def resolve_reflection_and_loading(method_evidence=None, functions=None):
    """Resolve literal reflection targets and preserve dynamic evidence."""
    evidence = method_evidence or {}
    function_names = [_name(item) for item in functions or []]
    reflection, loading, unresolved = [], [], []
    for method, record in evidence.items():
        instructions = record.get("instructions", []) if isinstance(record, dict) else []
        text = " ".join(map(str, instructions))
        values = STRING_RE.findall(text)
        class_values = [value for value in values if "." in value or value.startswith("L")]
        method_values = [value for value in values if value and "." not in value and "/" not in value and not value.endswith(".so")]
        reflection_uses = []
        if REFLECTION_RE.search(text):
            for operation in re.findall(r"(?:Class\.forName|loadClass|getMethod|getDeclaredMethod|Method\.invoke|Constructor\.newInstance)", text, re.IGNORECASE):
                candidates = []
                for name in function_names:
                    normalized = str(name).replace("/", ".")
                    if any(value.replace("/", ".").strip("L;") in normalized for value in class_values):
                        if not method_values or any(f"->{value}(" in str(name) or f".{value}(" in str(name) for value in method_values):
                            candidates.append(name)
                item = {"method": method, "operation": operation, "class_literals": class_values,
                        "method_literals": method_values, "target_candidates": sorted(set(candidates)),
                        "resolution": "literal_target" if candidates else "dynamic_target_unresolved",
                        "resolved": bool(candidates), "confidence": "high" if candidates else "low"}
                reflection_uses.append(item)
                if not candidates:
                    unresolved.append({**item, "reason": "reflection_target_not_recovered"})
            reflection.extend(reflection_uses)
        if LOAD_RE.search(text):
            load_operations = sorted(set(re.findall(
                r"(?:System\.load(?:Library)?|Runtime\.load(?:Library)?|dlopen|android_dlopen_ext|dlsym)", text, re.IGNORECASE)))
            library_literals = [value for value in values if value.endswith((".so", ".dll"))]
            if not library_literals and any(operation.lower() != "dlsym" for operation in load_operations) and values:
                library_literals = [values[0]]
            normalized_libraries = []
            for value in library_literals:
                base = value.rsplit("/", 1)[-1]
                variants = {value, base}
                if not base.endswith(".so") and not base.endswith(".dll"):
                    variants.update({"lib" + base + ".so", base + ".so"})
                normalized_libraries.extend(sorted(variants))
            candidates = [name for name in function_names if any(value.lower() in str(name).lower() for value in normalized_libraries)]
            symbol_literals = [value for value in values if value not in library_literals] if "dlsym" in text.lower() else []
            symbol_candidates = [name for name in function_names if name in symbol_literals]
            item = {"method": method, "operation": load_operations,
                    "library_literals": library_literals, "normalized_libraries": sorted(set(normalized_libraries)),
                    "symbol_lookups": symbol_literals, "target_candidates": sorted(set(candidates)),
                    "symbol_candidates": sorted(set(symbol_candidates)),
                    "resolution": "literal_library" if candidates else "dynamic_library_unresolved",
                    "resolved": bool(candidates), "confidence": "high" if candidates else "low"}
            loading.append(item)
            if not candidates and not library_literals:
                unresolved.append({**item, "reason": "computed_library_name"})
            elif not candidates:
                unresolved.append({**item, "reason": "library_not_present_in_recovered_functions"})
    return {"reflection": {"uses": reflection, "resolved_count": sum(x["resolved"] for x in reflection),
                            "unresolved_count": sum(not x["resolved"] for x in reflection)},
            "dynamic_loading": {"uses": loading, "resolved_count": sum(x["resolved"] for x in loading),
                                 "unresolved_count": sum(not x["resolved"] for x in loading)},
            "unresolved": unresolved, "mode": "literal_and_dynamic_reflection_resolution",
            "statistics": {"reflection": len(reflection), "loading": len(loading), "unresolved": len(unresolved)},
            "limitations": ["Reflection targets computed from non-literal values remain unresolved."]}


def resolve_native_operations(functions=None, elf=None):
    """Recover native libc/Bionic/Linux operations from symbols and instructions."""
    functions = functions or []
    imports = (elf or {}).get("imports", []) if isinstance(elf, dict) else []
    exports = (elf or {}).get("exports", []) if isinstance(elf, dict) else []
    records, unresolved = [], []
    names = set(str(value) for value in imports + exports)
    direct_symbols = {
        symbol.split("@", 1)[0].lower(): symbol for symbol in names
    }
    architecture = (elf or {}).get("architecture") if isinstance(elf, dict) else None
    abi_registers = {
        "aarch64": {"arguments": ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"], "return": "x0"},
        "arm": {"arguments": ["r0", "r1", "r2", "r3"], "return": "r0"},
        "x86_64": {"arguments": ["rdi", "rsi", "rdx", "rcx", "r8", "r9"], "return": "rax"},
        "x86": {"arguments": ["stack+4", "stack+8", "stack+12", "stack+16"], "return": "eax"},
    }.get(architecture, {"arguments": [], "return": None})
    for function in functions:
        name = _name(function)
        instructions = function.get("instructions", []) if isinstance(function, dict) else []
        text = " ".join(map(str, instructions))
        candidates = sorted(set(NATIVE_OPERATION_RE.findall(name + " " + text)))
        for operation in candidates:
            operation = operation.lower()
            channel = ("network" if operation in {"connect", "send", "sendto", "recv", "recvfrom", "socket"}
                       else "filesystem" if operation in {"open", "openat", "close", "read", "write", "pread", "pwrite", "stat", "access", "unlink", "rename"}
                       else "memory" if operation in {"mmap", "munmap"}
                       else "process" if operation in {"execve", "fork", "clone", "kill"}
                       else "device" if operation == "ioctl" else "syscall")
            direct_symbol = direct_symbols.get(operation)
            argument_registers = REGISTER_RE.findall(text)
            argument_roles = {
                "read": ["fd", "buffer", "count"], "recv": ["socket", "buffer", "length"],
                "write": ["fd", "buffer", "count"], "send": ["socket", "buffer", "length"],
                "open": ["path", "flags", "mode"], "openat": ["dirfd", "path", "flags", "mode"],
                "ioctl": ["fd", "request", "argument"], "mmap": ["address", "length", "protection", "flags", "fd", "offset"],
                "connect": ["socket", "address", "address_length"], "execve": ["path", "argv", "envp"],
            }.get(operation, [])
            records.append({"function": name, "operation": operation, "channel": channel,
                            "symbol": direct_symbol, "evidence": "elf_symbol" if direct_symbol else "instruction_match",
                            "argument_registers": argument_registers,
                            "argument_roles": [{"register": register, "role": role}
                                                for register, role in zip(argument_registers, argument_roles)],
                            "abi": {"architecture": architecture,
                                    "argument_registers": abi_registers["arguments"],
                                    "return_register": abi_registers["return"]},
                            "confidence": "high" if direct_symbol else "medium"})
        if re.search(r"\b(?:blr|call\s+\*|jalr|indirect_call)\b", text, re.IGNORECASE):
            unresolved.append({"function": name, "reason": "indirect_native_call", "instruction": text})
        if re.search(r"\bsyscall\b", text, re.IGNORECASE) and not candidates:
            unresolved.append({"function": name, "reason": "raw_syscall_number_unresolved", "instruction": text})
    recorded_symbols = {item.get("symbol") for item in records if item.get("symbol")}
    for symbol in sorted(names):
        operation = symbol.split("@", 1)[0].lower()
        if NATIVE_OPERATION_RE.fullmatch(operation) and symbol not in recorded_symbols:
            records.append({"function": None, "operation": operation, "channel": "unknown",
                            "symbol": symbol, "evidence": "elf_symbol_only", "argument_registers": [],
                            "confidence": "low"})
    channels = sorted({item["channel"] for item in records})
    return {"operations": records, "unresolved": unresolved,
            "statistics": {"operations": len(records), "unresolved": len(unresolved),
                           "channels": {channel: sum(item["channel"] == channel for item in records) for channel in channels}},
            "mode": "native_symbol_and_instruction_operation_recovery",
            "limitations": ["Indirect calls and raw syscall numbers without ABI context remain unresolved."]}


def resolve_android_context(manifest=None, functions=None, static_features=None, findings=None):
    """Construct a manifest-backed Android component/runtime context model."""
    manifest = manifest or {}
    components = manifest.get("components", [])
    permissions = set(manifest.get("permissions", []))
    static_features = static_features or {}

    component_records = []
    for component in components:
        name = _normalize_class_name(component.get("name"))
        exported = component.get("exported")
        if exported is None:
            exported = bool(component.get("intent_actions"))
        required = component.get("permission")
        component_records.append({**component, "normalized_name": name,
                                  "exported_effective": bool(exported),
                                  "permission_granted": not required or required in permissions,
                                  "entry_point": bool(exported) and (not required or required in permissions)})
    method_contexts = []
    for function in functions or []:
        name = _name(function)
        owner = _normalize_class_name(name.split("->", 1)[0])
        matches = [component for component in component_records
                   if owner == component["normalized_name"] or owner.endswith("." + component["normalized_name"])]
        method_contexts.append({"method": name, "owner_class": owner,
                                "component_candidates": matches,
                                "context_resolution": "manifest_component" if matches else "application_code"})
    lifecycle_contexts = []
    for callback in static_features.get("lifecycle", {}).get("callbacks", []):
        method = callback.get("method", "")
        owner = _normalize_class_name(method.split("->", 1)[0])
        candidates = [component["normalized_name"] for component in component_records
                      if owner == component["normalized_name"] or owner.endswith("." + component["normalized_name"])]
        lifecycle_contexts.append({**callback, "component_candidates": candidates, "entry_point": bool(candidates)})
    permission_checks = []
    for component in component_records:
        if component.get("permission"):
            permission_checks.append({"component": component["normalized_name"],
                                      "permission": component["permission"],
                                      "declared": component["permission"] in permissions,
                                      "entry_point": component["entry_point"]})
    external_entries = [component for component in component_records if component["entry_point"]]
    return {"package": manifest.get("package"), "permissions": sorted(permissions),
            "components": component_records, "method_contexts": method_contexts,
            "lifecycle_contexts": lifecycle_contexts, "permission_checks": permission_checks,
            "external_entry_points": external_entries,
            "statistics": {"components": len(component_records), "methods": len(method_contexts),
                           "resolved_methods": sum(bool(item["component_candidates"]) for item in method_contexts),
                           "external_entry_points": len(external_entries), "permission_checks": len(permission_checks)},
            "mode": "manifest_backed_android_runtime_context",
            "limitations": ["Framework callbacks and runtime-created components absent from the manifest remain unresolved."]}


def resolve_android_framework_semantics(manifest=None, method_evidence=None, static_features=None):
    """Apply a finite model of framework entry points, permissions, and IPC.

    This is data-driven framework semantics: it records the lifecycle/API
    transition and security context that can be proven from the manifest and
    bytecode, while retaining unknown runtime Binder/framework behavior as
    unresolved evidence.
    """
    manifest = manifest or {}
    evidence = method_evidence or {}
    api_roles = {
        "startActivity": "activity_launch", "startService": "service_launch",
        "bindService": "service_bind", "sendBroadcast": "broadcast_send",
        "registerReceiver": "receiver_registration", "ContentResolver": "provider_access",
        "Binder.transact": "binder_transaction", "AIBinder_transact": "binder_transaction",
        "PendingIntent": "deferred_intent", "JobScheduler": "scheduled_work",
        "AlarmManager": "scheduled_alarm", "WorkManager": "scheduled_work",
    }
    records, unresolved = [], []
    for method, value in evidence.items():
        text = " ".join(map(str, value.get("instructions", []))) if isinstance(value, dict) else ""
        matched = [(api, role) for api, role in api_roles.items() if api.lower() in text.lower()]
        for api, role in matched:
            record = {"method": method, "api": api, "role": role,
                      "component_candidates": [], "permission_context": [],
                      "resolution": "framework_api_semantics"}
            for component in manifest.get("components", []):
                name = str(component.get("name", ""))
                owner = str(method).split("->", 1)[0]
                if name and (name in owner or owner.endswith(name)):
                    record["component_candidates"].append(name)
                    if component.get("permission"):
                        record["permission_context"].append(component["permission"])
            records.append(record)
        if re.search(r"\b(?:transact|onTransact|sendBroadcast|startActivity)\b", text, re.I) and not matched:
            unresolved.append({"method": method, "reason": "framework_operation_not_classified"})
    return {"operations": records, "unresolved": unresolved,
            "statistics": {"operation_count": len(records), "unresolved_count": len(unresolved)},
            "mode": "finite_android_framework_api_semantics",
            "limitations": ["System-server implementation and runtime Binder parcels are outside static evidence."]}


def _flow_for_method(method, instructions, incoming, source_token, heap, source_method=False):
    """Propagate a symbolic source token through one method body."""
    tainted = set(incoming)
    register_taint = {value for value in incoming if REGISTER_RE.fullmatch(str(value))}
    field_taint = heap.setdefault("fields", {})
    array_taint = heap.setdefault("arrays", {})
    trace = []
    sink_arguments = []
    pending_return = "return-value" in tainted or source_method
    for instruction in instructions or []:
        text = str(instruction)
        move = MOVE_RE.search(text)
        move_result = MOVE_RESULT_RE.search(text)
        if move_result and pending_return and (not move or not move.group(2)):
            destination = move_result.group(1)
            register_taint.add(destination)
            tainted.add(destination)
            pending_return = False
            trace.append({"method": method, "instruction": text, "kind": "return_value_alias",
                          "from": "return-value", "to": destination, "tainted": True})
        if move and move.group(2) and (move.group(2) in register_taint or
                                       (pending_return and "move-result" in text.lower())):
            register_taint.add(move.group(1))
            tainted.add(move.group(1))
            pending_return = False
            trace.append({"method": method, "instruction": text, "kind": "register_alias",
                          "from": move.group(2), "to": move.group(1), "tainted": True})
        field = FIELD_RE.search(text)
        if field:
            operation, value, owner = field.group(1).lower(), field.group(2), field.group(3)
            field_name = field.group(4) or field.group(3) or "unknown_field"
            location = f"{method}:{owner or 'static'}:{field_name}"
            if operation.startswith(("iput", "sput")):
                is_tainted = value in register_taint or value in tainted
                if is_tainted:
                    field_taint[location] = True
                trace.append({"method": method, "instruction": text, "kind": "field_store",
                              "location": location, "tainted": is_tainted})
            elif operation.startswith(("iget", "sget")):
                is_tainted = field_taint.get(location, False)
                if is_tainted:
                    register_taint.add(value)
                    tainted.add(value)
                trace.append({"method": method, "instruction": text, "kind": "field_load",
                              "location": location, "tainted": is_tainted})
        array = ARRAY_RE.search(text)
        if array:
            operation, value, array_register = array.group(1).lower(), array.group(2), array.group(3)
            index = array.group(4) or "*"
            location = f"{method}:{array_register or 'unknown'}:{index}"
            if operation.startswith("aput"):
                is_tainted = value in register_taint or value in tainted
                if is_tainted:
                    array_taint[location] = True
                trace.append({"method": method, "instruction": text, "kind": "array_store",
                              "location": location, "tainted": is_tainted})
            else:
                is_tainted = array_taint.get(location, False)
                if is_tainted:
                    register_taint.add(value)
                    tainted.add(value)
                trace.append({"method": method, "instruction": text, "kind": "array_load",
                              "location": location, "tainted": is_tainted})
        invoke = INVOKE_RE.search(text)
        if invoke:
            arguments = REGISTER_RE.findall(invoke.group(1))
            is_tainted = any(argument in register_taint or argument in tainted for argument in arguments)
            if is_tainted:
                # A call result is represented by the following move-result,
                # or by the method's return summary when no destination is
                # available in the recovered instruction text.
                tainted.add("call-result")
                sink_arguments.extend(argument for argument in arguments if argument in tainted)
            trace.append({"method": method, "instruction": text, "kind": "invoke",
                          "arguments": arguments, "tainted_arguments": [argument for argument in arguments if argument in tainted],
                          "tainted": is_tainted})
        if re.search(r"\breturn(?:-object|-wide)?\s+(v\d+|p\d+|[xr]\d+)", text, re.IGNORECASE):
            returned = re.findall(r"\breturn(?:-object|-wide)?\s+(v\d+|p\d+|[xr]\d+)", text, re.IGNORECASE)[0]
            if source_method:
                # The returned register carries the symbolic source value
                # across the next call boundary.
                register_taint.add(returned)
                tainted.add(returned)
            if source_method or returned in register_taint or returned in tainted or "call-result" in tainted:
                tainted.add("return-value")
                trace.append({"method": method, "instruction": text, "kind": "return",
                              "tainted": True})
    if source_method:
        tainted.add("return-value")
        tainted.add(source_token)
    return tainted, trace, sink_arguments


def propagate_static_candidates(paths, points_to, method_evidence=None, functions=None):
    """Propagate symbolic source values through candidate route operations.

    This is a complete transfer pass for the supported instruction domain:
    registers, parameters, returns, fields, arrays, invokes, and JNI/native
    route nodes.  It emits an auditable trace rather than reducing flow to a
    boolean based only on graph reachability.
    """
    results = []
    alias_count = points_to.get("resolved_aliases", 0)
    evidence = method_evidence or {}
    function_names = {_name(function) for function in functions or []}
    function_map = {
        _name(function): function for function in functions or []
        if isinstance(function, dict) and _name(function)
    }
    for path in paths or []:
        item = dict(path)
        flow = dict(item.get("data_flow", {}))
        nodes = item.get("nodes", [])
        source = item.get("source", {}).get("symbol") or (nodes[0] if nodes else "unknown_source")
        sink = item.get("sink", {}).get("symbol") or (nodes[-1] if nodes else "unknown_sink")
        source_token = f"taint:{source}"
        # Seed only the logical source value.  Register taint is introduced
        # by an observed source return/parameter transfer, never by generic
        # register names, which caused false positives across unrelated code.
        incoming = {source_token}
        heap = {"fields": {}, "arrays": {}}
        trace = []
        sink_arguments = []
        for node in nodes:
            node_incoming = set(incoming)
            instructions = evidence.get(node, {}).get("instructions", []) if isinstance(evidence.get(node, {}), dict) else []
            # Native functions often carry their instructions on the function
            # record rather than in Java method evidence.
            if not instructions:
                function = function_map.get(node)
                instructions = function.get("instructions", []) if function else []
            incoming, node_trace, node_sink_args = _flow_for_method(
                node, instructions, incoming, source_token, heap, source_method=node == source
            )
            trace.append({"node": node, "input_taint": sorted(node_incoming),
                          "output_taint": sorted(incoming), "instructions": node_trace})
            sink_arguments.extend(node_sink_args)
            # A recovered boundary node transfers the symbolic value even if
            # its native instructions are unavailable.
            if node != source and (node in function_names or not instructions):
                incoming.add(source_token)
        has_instruction_evidence = any(step["instructions"] for step in trace)
        tainted_sink = bool(sink_arguments) or ("return-value" in incoming)
        flow["propagation_steps"] = trace
        flow["alias_evidence_count"] = alias_count
        flow["argument_tracking"] = "symbolic_register_and_heap_tracking"
        flow["source_token"] = source_token
        flow["data_flow_schema_version"] = "2.0"
        flow["sink_arguments"] = sorted(set(sink_arguments))
        flow["tainted_sink"] = tainted_sink
        flow["data_flow_candidate"] = tainted_sink
        flow["byte_flow_detected"] = False
        flow["data_flow_proven"] = False
        flow["runtime_verified"] = False
        flow["proof_level"] = "symbolic_value" if has_instruction_evidence else "call_path"
        flow["confidence"] = "medium" if has_instruction_evidence else "low"
        flow["unresolved_reasons"] = ([] if has_instruction_evidence else
                                      ["instruction_evidence_unavailable"])
        if not sink_arguments and "return-value" not in incoming:
            flow["unresolved_reasons"].append("source_to_sink_value_transfer_not_observed")
        flow["assumptions"] = ["Static analysis does not confirm concrete runtime bytes."]
        flow["flow_status"] = "propagated_candidate" if tainted_sink else "not_reached"
        flow["evidence_level"] = "operation_trace"
        item["data_flow"] = flow
        results.append(item)
    return results


def _merge_byte_flow_into_paths(paths, byte_flow):
    """Attach byte-flow evidence to the canonical per-path data-flow schema."""
    by_pair = {(item.get("source"), item.get("sink")): item
               for item in byte_flow.get("paths", [])}
    merged = []
    for path in paths:
        item = dict(path)
        flow = dict(item.get("data_flow", {}))
        source = path.get("source", {}).get("symbol")
        sink = path.get("sink", {}).get("symbol")
        byte_record = by_pair.get((source, sink), {})
        ranges = byte_record.get("byte_ranges", [])
        unresolved = list(flow.get("unresolved_reasons", []))
        unresolved.extend(byte_record.get("unresolved", []))
        if ranges:
            flow["byte_flow_detected"] = True
            flow["proof_level"] = "abstract_byte_range"
            flow["flow_status"] = "byte_range_candidate"
            flow["confidence"] = "medium"
        elif byte_record:
            flow["byte_flow_detected"] = False
            flow["proof_level"] = flow.get("proof_level", "symbolic_value")
        flow["byte_ranges"] = ranges
        flow["byte_provenance"] = ranges
        flow["byte_proven"] = False
        flow["data_flow_proven"] = False
        flow["runtime_verified"] = False
        flow["unresolved_reasons"] = unresolved
        flow.setdefault("assumptions", []).append(
            "Abstract byte ranges are provenance facts, not concrete runtime bytes."
        )
        item["data_flow"] = flow
        merged.append(item)
    return merged


def analyze_advanced_static(functions, edges, method_evidence=None, manifest=None,
                            java_functions=None, native_functions=None, paths=None,
                            static_features=None, elf=None, runtime_trace=None, fast=False):
    static_features = static_features or {}
    points_to = infer_points_to(method_evidence, functions, edges)
    ir = (build_static_ir(functions, edges, method_evidence) if not fast else {
        "schema_version": "1.0", "kind": "unified_instruction_ir",
        "functions": [], "edges": [],
        "statistics": {"function_count": 0, "edge_count": 0, "instruction_count": 0},
        "mode": "fast_skipped",
    })
    registered_jni = resolve_registered_jni(java_functions or [], native_functions or [], method_evidence)
    icc = resolve_icc(manifest or {}, static_features, method_evidence)
    intent_extras = resolve_intent_extras(method_evidence, edges)
    reflection_loading = resolve_reflection_and_loading(method_evidence, functions)
    native_operations = resolve_native_operations(functions, elf)
    android_context = resolve_android_context(manifest, java_functions or functions, static_features)
    android_framework = resolve_android_framework_semantics(manifest, method_evidence, static_features)
    lifecycle = resolve_lifecycle(static_features, manifest or {}, java_functions or [])
    jni_bridges = {"bridges": [], "unresolved": []}
    # Conventional bridge records are supplied by the analyzer through the
    # native/java function sets; recover the same identities for the advanced
    # state summary when callers invoke this function directly.
    from .static_analysis import resolve_jni_bridges
    jni_bridges = resolve_jni_bridges(java_functions or [], native_functions or [], method_evidence=method_evidence)
    jni_state = resolve_jni_state_bindings(jni_bridges, method_evidence, native_functions)
    jni_values = resolve_jni_value_transfers(jni_bridges)
    native_effects = summarize_native_side_effects(native_functions or functions)
    indirect_calls = resolve_indirect_calls(functions, edges)
    dispatch_targets = resolve_dispatch_targets(functions, edges)
    cross_language_flow = summarize_cross_language_flow(paths or [], jni_bridges, jni_values)
    buffer_flow = infer_buffer_string_flow(method_evidence, functions)
    constants = propagate_constants(method_evidence, functions)
    propagated_paths = propagate_static_candidates(paths or [], points_to, method_evidence, functions)
    byte_flow = (analyze_byte_ranges(propagated_paths, method_evidence, functions, jni_values)
                 if not fast else {
                     "paths": [], "statistics": {"path_count": 0, "paths_with_byte_ranges": 0},
                     "mode": "fast_skipped",
                 })
    propagated_paths = _merge_byte_flow_into_paths(propagated_paths, byte_flow)
    runtime_validation = validate_runtime_trace(propagated_paths, runtime_trace)
    for path, verified in zip(propagated_paths, runtime_validation.get("paths", [])):
        flow = path.setdefault("data_flow", {})
        flow["runtime_verified"] = bool(verified.get("runtime_verified"))
        if flow["runtime_verified"]:
            flow["data_flow_proven"] = True
            flow["byte_proven"] = True
            flow["proof_level"] = "concrete_runtime_bytes"
            flow["runtime_matches"] = verified.get("matches", [])
    return {
        "ir": ir,
        "points_to": points_to,
        "registered_jni": registered_jni,
        "jni_state_bindings": jni_state,
        "jni_value_transfers": jni_values,
        "native_side_effects": native_effects,
        "indirect_calls": indirect_calls,
        "dispatch_targets": dispatch_targets,
        "cross_language_flow": cross_language_flow,
        "buffer_string_flow": buffer_flow,
        "constant_propagation": constants,
        "byte_flow": byte_flow,
        "runtime_validation": runtime_validation,
        "icc_resolution": icc,
        "intent_extras_resolution": intent_extras,
        "lifecycle_resolution": lifecycle,
        "reflection_resolution": reflection_loading["reflection"],
        "dynamic_loading_resolution": reflection_loading["dynamic_loading"],
        "native_operations": native_operations,
        "android_context": android_context,
        "android_framework": android_framework,
        "paths": propagated_paths,
    }
