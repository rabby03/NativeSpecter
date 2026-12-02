# Run by Ghidra's analyzeHeadless. Compatible with Ghidra's bundled Jython.
# Exports recovered functions and direct call references as JSON.
import json
from ghidra.program.model.symbol import RefType

out_path = getScriptArgs()[0]
fm = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
refs = currentProgram.getReferenceManager()

functions = []
edges = []
function_by_entry = {}

for fn in fm.getFunctions(True):
    entry = fn.getEntryPoint()
    name = fn.getName()
    record = {
        "name": name,
        "entry": str(entry),
        "body_start": str(fn.getBody().getMinAddress()),
        "body_end": str(fn.getBody().getMaxAddress()),
        "is_external": bool(fn.isExternal()),
        "signature": str(fn.getSignature())
    }
    functions.append(record)
    function_by_entry[str(entry)] = name

for fn in fm.getFunctions(True):
    caller = fn.getName()
    body = fn.getBody()
    for addr in listing.getInstructionAddresses(body, True):
        ins = listing.getInstructionAt(addr)
        if ins is None:
            continue
        for ref in refs.getReferencesFrom(addr):
            if ref.getReferenceType().isCall():
                target_fn = fm.getFunctionAt(ref.getToAddress())
                if target_fn is None:
                    target_fn = fm.getFunctionContaining(ref.getToAddress())
                if target_fn is not None:
                    edges.append({
                        "caller": caller,
                        "callee": target_fn.getName(),
                        "site": str(addr),
                        "target": str(ref.getToAddress())
                    })

result = {
    "program": currentProgram.getName(),
    "language": str(currentProgram.getLanguageID()),
    "compiler": str(currentProgram.getCompilerSpec().getCompilerSpecID()),
    "functions": functions,
    "edges": edges
}
with open(out_path, "w") as f:
    json.dump(result, f, indent=2)
