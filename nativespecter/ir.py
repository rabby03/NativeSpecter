"""Normalized instruction-level IR for Java/Dex and native graph records."""

import re


RETURN_OPS = {"return", "return-void", "return-object", "return-wide", "ret", "eret"}
THROW_OPS = {"throw", "athrow"}
BRANCH_RE = re.compile(r"^(?:if-|goto|switch|tableswitch|lookupswitch|b\.|cbz|cbnz|beq|bne|blt|bgt|ble|bge)", re.I)
ADDRESS_RE = re.compile(r"^(0x[0-9a-f]+|[0-9a-f]+):?\s+", re.I)
REGISTER_RE = re.compile(r"\b(?:v\d+|p\d+|x\d+|w\d+|r\d+)\b", re.I)


def _function_name(function):
    if isinstance(function, str):
        return function
    return function.get("name") or function.get("symbol") or ""


def _opcode(text):
    value = ADDRESS_RE.sub("", str(text).strip())
    value = value.split(":", 1)[-1].strip() if ":" in value.split()[0] else value
    return value.split(None, 1)[0].lower() if value else "unknown"


def _operation_kind(opcode, text):
    lower = str(text).lower()
    if "invoke" in opcode or opcode in {"call", "bl", "blr", "jal", "jalr"}:
        return "invoke"
    if opcode in {"move", "move-object", "move-result", "move-result-object", "mov", "lea"}:
        return "assign"
    if opcode.startswith(("iget", "iput", "sget", "sput")) or "field" in lower:
        return "field_access"
    if opcode in {"aget", "aput", "aget-object", "aput-object", "ld", "ldr", "str"}:
        return "array_or_memory_access"
    if opcode.startswith("const") or opcode in {"new-instance", "new-array", "new", "alloca"}:
        return "constant_or_allocation"
    if opcode in RETURN_OPS:
        return "return"
    if opcode in THROW_OPS:
        return "throw"
    if BRANCH_RE.match(opcode):
        return "branch"
    if opcode in {"nop", "unknown"}:
        return "other"
    return "compute_or_system_operation"


def normalize_instruction(text, index, address=None):
    raw = str(text).strip()
    opcode = _opcode(raw)
    return {
        "id": index,
        "address": str(address) if address is not None else None,
        "opcode": opcode,
        "kind": _operation_kind(opcode, raw),
        "text": raw,
        "operands": raw.split(None, 1)[1] if len(raw.split(None, 1)) > 1 else "",
    }


def _split_blocks(instructions):
    if not instructions:
        return []
    starts = {0}
    for index, instruction in enumerate(instructions):
        if instruction["kind"] == "branch" or instruction["kind"] in {"return", "throw"}:
            if index + 1 < len(instructions):
                starts.add(index + 1)
    ordered = sorted(starts)
    blocks = []
    for position, start in enumerate(ordered):
        end = ordered[position + 1] if position + 1 < len(ordered) else len(instructions)
        blocks.append({
            "id": f"block_{position}",
            "start_instruction": start,
            "end_instruction": end - 1,
            "instructions": instructions[start:end],
        })
    return blocks


def _ssa_for_instructions(instructions):
    """Build a lightweight register SSA overlay for Dex/native text."""
    versions = {}
    definitions = []
    uses = []
    values = []
    for instruction in instructions:
        text = instruction["text"]
        registers = REGISTER_RE.findall(text)
        opcode = instruction["opcode"]
        destination = registers[0] if registers and opcode not in RETURN_OPS and instruction["kind"] not in {"branch", "throw"} else None
        if destination:
            versions[destination] = versions.get(destination, 0) + 1
            definition = f"{destination}#{versions[destination]}"
            definitions.append({"instruction": instruction["id"], "register": destination,
                                "ssa": definition, "opcode": opcode})
            uses_for_instruction = registers[1:]
        else:
            definition = None
            uses_for_instruction = registers
        use_records = []
        for register in uses_for_instruction:
            use_records.append({"register": register,
                                "ssa": f"{register}#{versions.get(register, 0)}"})
        uses.append({"instruction": instruction["id"], "values": use_records})
        values.append({"instruction": instruction["id"], "definition": definition,
                       "uses": use_records})
    return {"definitions": definitions, "uses": uses, "values": values,
            "final_versions": dict(versions)}


def _descriptor_parts(name):
    descriptor = str(name).split("->", 1)[-1]
    if "(" not in descriptor or ")" not in descriptor:
        return [], None
    args, returns = descriptor.split("(", 1)[1].split(")", 1)
    types = []
    current = ""
    for char in args:
        current += char
        if char == ";":
            types.append(current)
            current = ""
        elif char in "ZBCSIJFDV" and current not in {"L", "["}:
            types.append(current)
            current = ""
    if current:
        types.append(current)
    return types, returns


def build_unified_ir(functions, edges, method_evidence=None):
    """Build a shared instruction/basic-block representation for all languages."""
    method_evidence = method_evidence or {}
    records = []
    for function in functions or []:
        name = _function_name(function)
        if not name:
            continue
        evidence = method_evidence.get(name, {}) if isinstance(method_evidence, dict) else {}
        raw_instructions = evidence.get("instructions", []) if isinstance(evidence, dict) else []
        addresses = evidence.get("instruction_addresses", []) if isinstance(evidence, dict) else []
        if not raw_instructions and isinstance(function, dict):
            raw_instructions = function.get("instructions", [])
            addresses = function.get("instruction_addresses", [])
        instructions = [normalize_instruction(text, index, addresses[index] if index < len(addresses) else None)
                        for index, text in enumerate(raw_instructions)]
        ssa = _ssa_for_instructions(instructions)
        args, returns = _descriptor_parts(name)
        records.append({
            "id": name,
            "language": function.get("language") if isinstance(function, dict) else None,
            "api_type": function.get("api_type") if isinstance(function, dict) else None,
            "signature": function.get("signature") if isinstance(function, dict) else None,
            "parameters": [{"index": index, "type": value} for index, value in enumerate(args)],
            "return_type": returns,
            "instructions": instructions,
            "basic_blocks": _split_blocks(instructions),
            "ssa": ssa,
            "entry": function.get("entry") if isinstance(function, dict) else None,
            "external": bool(function.get("is_external", False)) if isinstance(function, dict) else False,
        })
    return {
        "schema_version": "1.0",
        "kind": "unified_instruction_ir",
        "functions": records,
        "edges": [dict(edge) for edge in edges or []],
        "statistics": {
            "function_count": len(records),
            "edge_count": len(edges or []),
            "instruction_count": sum(len(item["instructions"]) for item in records),
            "basic_block_count": sum(len(item["basic_blocks"]) for item in records),
            "java_functions": sum(item["language"] == "java" for item in records),
            "native_functions": sum(item["language"] == "native" for item in records),
            "ssa_definition_count": sum(len(item["ssa"]["definitions"]) for item in records),
            "ssa_use_count": sum(len(item["ssa"]["uses"]) for item in records),
        },
        "limitations": [
            "Instruction detail depends on Androguard and Ghidra recovery.",
            "This is a normalized IR, not a sound SSA, heap, or machine-code semantics model.",
        ],
    }
