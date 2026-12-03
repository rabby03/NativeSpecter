import json
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

def load_inventory(kind):
    if kind not in ("sources", "sinks"):
        raise ValueError("kind must be 'sources' or 'sinks'")
    with (DATA_DIR / f"{kind}.json").open(encoding="utf-8") as stream:
        return json.load(stream)

def normalize_symbol(name):
    # Strip ELF symbol version suffix (e.g. foo@@LIBC).
    return name.split("@", 1)[0]

def match_symbol(name, inventory):
    clean = normalize_symbol(name)
    hits = []
    for item in inventory:
        aliases = set(item.get("aliases", [])) | {item["api"]}
        if clean in aliases:
            hits.append(item)
    return hits

def detect_findings(functions, imports, exports=None):
    sources = load_inventory("sources")
    sinks = load_inventory("sinks")
    symbols = set(imports or []) | set(exports or [])
    symbols.update(fn.get("name", "") for fn in (functions or []))
    findings = []
    for symbol in sorted(s for s in symbols if s):
        for kind, inventory in (("source", sources), ("sink", sinks)):
            for item in match_symbol(symbol, inventory):
                findings.append({
                    "kind": kind,
                    "symbol": symbol,
                    "api": item["api"],
                    "api_type": item.get("api_type", "native_or_legacy"),
                    "library": item["library"],
                    "category": item["category"],
                    "description": item["description"],
                    "taint_parameter": item.get("taint_parameter"),
                    "confidence": item.get("confidence", "low"),
                    "context_required": item.get("context_required", True),
                    "evidence": "symbol_or_function_name_match",
                })
    return findings
