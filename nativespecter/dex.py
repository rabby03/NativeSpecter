"""DEX/Java call-graph extraction using Androguard."""

import json
from pathlib import Path
from .evidence import collect_method_evidence, manifest_evidence


def method_symbol(method):
    if hasattr(method, "get_class_name"):
        return f"{method.get_class_name()}->{method.get_name()}{method.get_descriptor()}"
    return str(method)


def analyze_dex(apk_path, output_dir):
    """Extract a normalized Java/API graph and write java_graph.json."""
    try:
        from androguard.misc import AnalyzeAPK
    except ImportError as exc:
        raise RuntimeError("APK Java analysis requires androguard>=4.1") from exc

    try:
        from loguru import logger
        logger.disable("androguard")
    except ImportError:
        pass

    apk, _dex_files, analysis = AnalyzeAPK(str(Path(apk_path).resolve()))
    call_graph = analysis.get_call_graph()
    manifest = manifest_evidence(apk)
    method_evidence = collect_method_evidence(call_graph)
    functions = []
    for node, attrs in call_graph.nodes(data=True):
        functions.append({
            "name": method_symbol(node),
            "language": "java",
            "api_type": "java_api" if attrs.get("external") else "java_code",
            "is_external": bool(attrs.get("external", False)),
            "method_name": attrs.get("methodname"),
            "class_name": attrs.get("classname"),
            "descriptor": attrs.get("descriptor"),
        })

    edges = []
    for caller, callee, attrs in call_graph.edges(data=True):
        edges.append({
            "caller": method_symbol(caller),
            "callee": method_symbol(callee),
            "site": str(attrs.get("offset", "")),
            "language": "java",
        })

    result = {
        "schema_version": "0.3",
        "backend": "androguard",
        "package": apk.get_package(),
        "version_name": getattr(apk, "get_androidversion_name", apk.get_androidversion_code)(),
        "version_code": apk.get_androidversion_code(),
        "permissions": manifest["permissions"],
        "manifest": manifest,
        "method_evidence": method_evidence,
        "functions": functions,
        "edges": edges,
        "statistics": {"function_count": len(functions), "edge_count": len(edges)},
    }
    output_path = Path(output_dir) / "java_graph.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    return result, output_path
