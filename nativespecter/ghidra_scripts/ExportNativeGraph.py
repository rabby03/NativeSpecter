# Ghidra post-script. Exports recovered functions and direct call references.
# Invoke with: -postScript ExportNativeGraph.py /absolute/path/output.json
import json

args = getScriptArgs()
if len(args) < 1:
    raise Exception("Output JSON path argument required")
out_path = args[0]

function_manager = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
reference_manager = currentProgram.getReferenceManager()

functions = []
edges = []

def source_file_for(function):
    # Function/source methods vary slightly between Ghidra versions and are
    # absent when the binary has no DWARF/debug source information.
    for owner in (function, listing.getInstructionAt(function.getEntryPoint())):
        if owner is None:
            continue
        for method_name in ("getSourceFile", "getSourceFileName"):
            try:
                method = getattr(owner, method_name)
                value = method()
                if value:
                    return str(value)
            except Exception:
                pass
    return None

for function in function_manager.getFunctions(True):
    source_file = source_file_for(function)
    record = {
        "name": function.getName(),
        "entry": str(function.getEntryPoint()),
        "body_start": str(function.getBody().getMinAddress()),
        "body_end": str(function.getBody().getMaxAddress()),
        "is_external": bool(function.isExternal()),
        "signature": str(function.getSignature()),
        "instruction_addresses": [],
        "instructions": [],
        "source_locations": []
    }
    if source_file:
        record["source_file"] = source_file
    functions.append(record)
    native_record = functions[-1]
    native_instructions = listing.getInstructions(function.getBody(), True)
    while native_instructions.hasNext():
        instruction = native_instructions.next()
        native_record["instruction_addresses"].append(str(instruction.getAddress()))
        native_record["instructions"].append(str(instruction))
        try:
            source_line = instruction.getSourceLineNumber()
        except Exception:
            source_line = -1
        if source_line is not None and source_line >= 0:
            native_record["source_locations"].append({
                "address": str(instruction.getAddress()),
                "source_file": source_file,
                "line": int(source_line),
            })

for function in function_manager.getFunctions(True):
    if function.isExternal():
        continue
    body = function.getBody()
    instructions = listing.getInstructions(body, True)
    while instructions.hasNext():
        instruction = instructions.next()
        address = instruction.getAddress()
        refs = reference_manager.getReferencesFrom(address)
        for ref in refs:
            if not ref.getReferenceType().isCall():
                continue
            target = function_manager.getFunctionAt(ref.getToAddress())
            if target is None:
                target = function_manager.getFunctionContaining(ref.getToAddress())
            if target is not None:
                edges.append({
                    "caller": function.getName(),
                    "callee": target.getName(),
                    "site": str(address),
                    "target": str(ref.getToAddress())
                })

result = {
    "program": currentProgram.getName(),
    "language": str(currentProgram.getLanguageID()),
    "compiler": str(currentProgram.getCompilerSpec().getCompilerSpecID()),
    "functions": functions,
    "edges": edges
}
with open(out_path, "w") as output:
    json.dump(result, output, indent=2)
