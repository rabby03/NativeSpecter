# Ghidra post-script. Exports recovered functions and direct call references.
# Invoke with: -postScript ExportNativeGraph.py /absolute/path/output.json
import json
from ghidra.program.model.address import AddressSet

args = getScriptArgs()
if len(args) < 1:
    raise Exception("Output JSON path argument required")
out_path = args[0]

function_manager = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
reference_manager = currentProgram.getReferenceManager()

functions = []
edges = []
for function in function_manager.getFunctions(True):
    functions.append({
        "name": function.getName(),
        "entry": str(function.getEntryPoint()),
        "body_start": str(function.getBody().getMinAddress()),
        "body_end": str(function.getBody().getMaxAddress()),
        "is_external": bool(function.isExternal()),
        "signature": str(function.getSignature())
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
