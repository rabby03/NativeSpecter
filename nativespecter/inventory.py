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
    return str(name).split("@", 1)[0]


def symbol_variants(name):
    """Return common ELF, Java, JNI and Dalvik spellings of one API name."""
    value = normalize_symbol(name)
    variants = {value}

    # Dalvik/JNI descriptors: Lpkg/Class$Inner;->method(args)return
    if value.startswith("L") and ";->" in value:
        value = value[1:].split(";->", 1)[0] + "." + value.split(";->", 1)[1].split("(", 1)[0]
        variants.add(value)
    elif value.startswith("L") and ";" in value:
        variants.add(value[1:].split(";", 1)[0])

    # JNI exported names, including escaped '$' (0x24), '/' (0x2f), and '_'.
    if value.startswith("Java_"):
        decoded = value[5:]
        decoded = decoded.replace("_00024", "$").replace("_0002f", "/").replace("_0005f", "_")
        variants.add(decoded.replace("/", ".").replace("_", "."))

    expanded = set()
    for variant in variants:
        expanded.add(variant)
        expanded.add(variant.replace("/", "."))
        expanded.add(variant.replace("$", "."))
        expanded.add(variant.replace("/", ".").replace("$", "."))
    return expanded


def _alias_matches(symbol, alias):
    for variant in symbol_variants(symbol):
        if alias.endswith(".*"):
            if variant.startswith(alias[:-1]):
                return True
        elif variant == alias or variant in symbol_variants(alias):
            return True
    return False


def api_domain(item):
    """Return a stable, human-readable API family for a catalog entry."""
    api_type = item.get("api_type", "native_or_legacy")
    library = item.get("library", "unknown")
    return item.get("domain") or api_type or library

def match_symbol(name, inventory):
    hits = []
    for item in inventory:
        aliases = set(item.get("aliases", [])) | {item["api"]}
        if any(_alias_matches(name, alias) for alias in aliases):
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
                    "api_domain": api_domain(item),
                    "api_library": item.get("library", "unknown"),
                    "library": item["library"],
                    "category": item["category"],
                    "boundary": item.get("boundary"),
                    "description": item["description"],
                    "taint_parameter": item.get("taint_parameter"),
                    "confidence": item.get("confidence", "low"),
                    "context_required": item.get("context_required", True),
                    "evidence": "symbol_or_function_name_match",
                })
    return findings
