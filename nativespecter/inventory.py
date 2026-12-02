import json
from pathlib import Path

DATA = Path(__file__).parent / "data"

def load_inventory(kind):
    path = DATA / (kind + ".json")
    with path.open(encoding="utf-8") as f:
        return json.load(f)

def match_name(name, inventory):
    # Exact symbol matching after removing common ELF symbol version suffixes.
    clean = name.split("@", 1)[0]
    matches = []
    for item in inventory:
        names = [item["api"]] + item.get("aliases", [])
        if clean in names:
            matches.append(item)
    return matches

def detect_findings(functions, imports):
    sources, sinks = load_inventory("sources"), load_inventory("sinks")
    findings = []
    candidates = set(imports or [])
    for fn in functions or []:
        candidates.add(fn.get("name", ""))
    for name in sorted(x for x in candidates if x):
        for kind, inventory in (("source", sources), ("sink", sinks)):
            for item in match_name(name, inventory):
                findings.append({
                    "kind": kind, "symbol": name, "api": item["api"],
                    "category": item["category"], "library": item["library"],
                    "description": item["description"],
                    "confidence": item["confidence"],
                    "context_required": item["context_required"],
                    "evidence": "symbol_or_function_name_match"
                })
    return findings
