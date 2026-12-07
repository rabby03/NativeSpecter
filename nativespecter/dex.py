"""DEX/Java call-graph extraction using Androguard."""

import json
import os
import shutil
from pathlib import Path
from .evidence import collect_method_evidence, manifest_evidence
from .static_analysis import analyze_java_features
from .cache_utils import sha256_file


def method_symbol(method):
    if hasattr(method, "get_class_name"):
        class_name = method.get_class_name()
        getter = getattr(method, "get_name", None)
        method_name = getter() if getter else getattr(method, "name", "")
        descriptor_getter = getattr(method, "get_descriptor", None)
        descriptor = descriptor_getter() if descriptor_getter else getattr(method, "descriptor", "")
        return f"{class_name}->{method_name}{descriptor}"
    return str(method)


def class_path(class_name):
    """Normalize a DEX class descriptor to a source-like class path."""
    if not class_name:
        return None
    value = str(class_name)
    if value.startswith("L") and value.endswith(";"):
        value = value[1:-1]
    value = value.replace(".", "/")
    if not value.startswith("/"):
        value = "/" + value
    return value if value.endswith(".java") else value + ".java"


def _source_file(method, attrs, source_files):
    """Best-effort DEX SourceFile lookup for a method."""
    for key in ("source_file", "sourceFile", "source"):
        value = attrs.get(key)
        if value:
            return str(value)
    for candidate in (method, getattr(method, "method", None)):
        getter = getattr(candidate, "get_source_file", None)
        if getter:
            try:
                value = getter()
                if value:
                    return str(value)
            except Exception:
                pass
    class_name = attrs.get("classname")
    return source_files.get(class_name)


def analyze_dex(apk_path, output_dir, cache_dir=None, write_output=True):
    """Extract a normalized Java/API graph and write java_graph.json."""
    apk_path = Path(apk_path).resolve()
    output_path = Path(output_dir) / "modular" / "java" / "java_graph.json"
    cache_path = None
    if cache_dir:
        cache_path = Path(cache_dir).resolve() / f"{sha256_file(apk_path)}.json"
        if cache_path.is_file():
            if write_output:
                output_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cache_path, output_path)
            with cache_path.open(encoding="utf-8") as stream:
                return json.load(stream), output_path
    try:
        from androguard.misc import AnalyzeAPK
    except ImportError as exc:
        raise RuntimeError("APK Java analysis requires androguard>=4.1") from exc

    try:
        from loguru import logger
        logger.disable("androguard")
    except ImportError:
        pass

    apk, _dex_files, analysis = AnalyzeAPK(str(apk_path))
    call_graph = analysis.get_call_graph()
    manifest = manifest_evidence(apk)
    method_evidence = collect_method_evidence(call_graph)
    source_files = {}
    for dex in _dex_files:
        for clazz in dex.get_classes():
            getter = getattr(clazz, "get_source_file", None)
            if not getter:
                continue
            try:
                source_file = getter()
            except Exception:
                source_file = None
            if source_file:
                source_files[clazz.get_name()] = str(source_file)
    functions = []
    for node, attrs in call_graph.nodes(data=True):
        source_file = _source_file(node, attrs, source_files)
        function = {
            "name": method_symbol(node),
            "language": "java",
            "api_type": "java_api" if attrs.get("external") else "java_code",
            "is_external": bool(attrs.get("external", False)),
            "method_name": attrs.get("methodname"),
            "class_name": attrs.get("classname"),
            "descriptor": attrs.get("descriptor"),
            "is_native": bool(attrs.get("native", False) or attrs.get("is_native", False)),
        }
        normalized_class_path = class_path(attrs.get("classname"))
        if normalized_class_path:
            function["class_path"] = normalized_class_path
        if source_file:
            function["source_file"] = source_file
        functions.append(function)

    edges = []
    for caller, callee, attrs in call_graph.edges(data=True):
        edges.append({
            "caller": method_symbol(caller),
            "callee": method_symbol(callee),
            "kind": "java_call",
            "site": str(attrs.get("offset", "")),
            "language": "java",
            "resolution": "androguard_call_graph",
        })

    # Some otherwise valid APKs omit the optional android:versionName
    # attribute.  Androguard's getter indexes the manifest dictionary
    # directly and raises KeyError in that case, which would discard the
    # entire sample.  Version metadata is auxiliary to graph extraction, so
    # keep analysis usable when either version field is unavailable.
    try:
        version_name = apk.get_androidversion_name()
    except (AttributeError, KeyError, TypeError, ValueError):
        version_name = None
    try:
        version_code = apk.get_androidversion_code()
    except (AttributeError, KeyError, TypeError, ValueError):
        version_code = None

    result = {
        "schema_version": "0.3",
        "backend": "androguard",
        "package": apk.get_package(),
        "version_name": version_name,
        "version_code": version_code,
        "permissions": manifest["permissions"],
        "manifest": manifest,
        "method_evidence": method_evidence,
        "functions": functions,
        "edges": edges,
        "statistics": {"function_count": len(functions), "edge_count": len(edges)},
    }
    result["static_features"] = analyze_java_features(functions, manifest, edges)
    if cache_path:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = cache_path.with_name(f".{cache_path.name}.{os.getpid()}.tmp")
        try:
            if write_output:
                output_path.parent.mkdir(parents=True, exist_ok=True)
                with output_path.open("w", encoding="utf-8") as stream:
                    json.dump(result, stream, separators=(",", ":"))
                shutil.copy2(output_path, temporary)
            else:
                with temporary.open("w", encoding="utf-8") as stream:
                    json.dump(result, stream, separators=(",", ":"))
            os.replace(temporary, cache_path)
        finally:
            temporary.unlink(missing_ok=True)
    elif write_output:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
    return result, output_path
