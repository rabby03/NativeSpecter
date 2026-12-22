
"""DEX/Java call-graph extraction using Androguard."""

import gc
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
        descriptor = (
            descriptor_getter()
            if descriptor_getter
            else getattr(method, "descriptor", "")
        )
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


def analyze_dex(
    apk_path,
    output_dir,
    cache_dir=None,
    write_output=True,
    progress=None,
):
    """Extract a normalized Java/API graph and write java_graph.json."""

    apk_path = Path(apk_path).resolve()

    def report(stage, detail):
        if progress:
            progress(stage, detail)

    output_path = (
        Path(output_dir)
        / "modular"
        / "java"
        / "java_graph.json"
    )

    cache_path = None

    if cache_dir:
        cache_path = (
            Path(cache_dir).resolve()
            / f"compact-v2-{sha256_file(apk_path)}.json"
        )

        if cache_path.is_file():
            report("cache", f"using cached graph for {apk_path.name}")

            if write_output:
                output_path.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )
                shutil.copy2(cache_path, output_path)

            with cache_path.open(encoding="utf-8") as stream:
                return json.load(stream), output_path

    # ---------------------------------------------------------
    # Androguard imports
    # ---------------------------------------------------------

    try:
        from androguard.misc import AnalyzeAPK

    except ImportError as exc:
        raise RuntimeError(
            "APK Java analysis requires androguard>=4.1"
        ) from exc

    try:
        from loguru import logger
        logger.disable("androguard")
    except ImportError:
        pass

    # ---------------------------------------------------------
    # Load APK
    # ---------------------------------------------------------

    report("load", f"opening {apk_path.name} with Androguard")

    apk, dex_files, analysis = AnalyzeAPK(str(apk_path))

    manifest = manifest_evidence(apk)

    # Capture APK scalars now so the Androguard APK object (which pins
    # every DEX in memory) can be released before the graph loops on
    # huge multi-DEX APKs; peak RSS there is the sum of DEX objects,
    # the call graph, and the lists built from it.
    package_name = apk.get_package()
    try:
        version_name = apk.get_androidversion_name()
    except (AttributeError, KeyError, TypeError, ValueError):
        version_name = None
    try:
        version_code = apk.get_androidversion_code()
    except (AttributeError, KeyError, TypeError, ValueError):
        version_code = None

    # IMPORTANT FIX:
    # Androguard may return a filter/iterator rather than a list.
    # Convert it once because we need len() and indexed access.
    dex_names = list(apk.get_dex_names() or [])

    functions = []
    edges = []
    method_evidence = {}

    dex_count = len(dex_files)
    total_nodes = 0
    total_edges = 0

    if not dex_files:
        report("dex", "APK contains no DEX bytecode")

    # ---------------------------------------------------------
    # Analyze the complete DEX set together so cross-DEX references resolve.
    # ---------------------------------------------------------

    display_names = ", ".join(dex_names) or f"{dex_count} DEX file(s)"
    report("load", f"loaded {dex_count} DEX file(s): {display_names}")

    if analysis is not None:

        # -----------------------------------------------------
        # Call graph
        # -----------------------------------------------------

        report(
            "call_graph",
            "building combined cross-DEX graph",
        )

        call_graph = analysis.get_call_graph()

        node_count = call_graph.number_of_nodes()
        edge_count = call_graph.number_of_edges()

        total_nodes += node_count
        total_edges += edge_count

        report(
            "call_graph",
            f"combined graph: {node_count} nodes, {edge_count} edges",
        )

        # -----------------------------------------------------
        # Source file mapping
        # -----------------------------------------------------

        source_files = {}

        for dex in dex_files:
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

        # DEX objects are only needed via the call graph from here on.
        del dex_files, apk
        gc.collect()

        # -----------------------------------------------------
        # Method evidence
        # -----------------------------------------------------

        report(
            "evidence",
            "collecting method evidence for combined graph",
        )

        method_evidence.update(
            collect_method_evidence(call_graph)
        )

        # -----------------------------------------------------
        # Normalize functions
        # -----------------------------------------------------

        for node, attrs in call_graph.nodes(data=True):

            source_file = _source_file(
                node,
                attrs,
                source_files,
            )

            function = {
                "name": method_symbol(node),
                "language": "java",
                "api_type": (
                    "java_api"
                    if attrs.get("external")
                    else "java_code"
                ),
                "is_external": bool(
                    attrs.get("external", False)
                ),
                "method_name": attrs.get("methodname"),
                "class_name": attrs.get("classname"),
                "descriptor": attrs.get("descriptor"),
                "is_native": bool(
                    attrs.get("native", False)
                    or attrs.get("is_native", False)
                ),
            }

            normalized_class_path = class_path(
                attrs.get("classname")
            )

            if normalized_class_path:
                function["class_path"] = normalized_class_path

            if source_file:
                function["source_file"] = source_file

            functions.append(function)

        # -----------------------------------------------------
        # Normalize call edges
        # -----------------------------------------------------

        for caller, callee, attrs in call_graph.edges(data=True):

            edges.append({
                "caller": method_symbol(caller),
                "callee": method_symbol(callee),
                "kind": "java_call",
                "site": str(attrs.get("offset", "")),
                "language": "java",
                "resolution": "androguard_call_graph",
            })

    del call_graph
    del analysis
    gc.collect()

    # ---------------------------------------------------------
    # Final result
    # ---------------------------------------------------------

    result = {
        "schema_version": "0.3",
        "backend": "androguard",
        "package": package_name,
        "version_name": version_name,
        "version_code": version_code,
        "permissions": manifest["permissions"],
        "manifest": manifest,
        "method_evidence": method_evidence,
        "functions": functions,
        "edges": edges,
        "statistics": {
            "function_count": len(functions),
            "edge_count": len(edges),
            "dex_count": dex_count,
            "call_graph_nodes": total_nodes,
            "call_graph_edges": total_edges,
            "cross_dex_edges_resolved": True,
        },
    }

    result["static_features"] = analyze_java_features(
        functions,
        manifest,
        edges,
    )

    # ---------------------------------------------------------
    # Save cache and output
    # ---------------------------------------------------------

    if cache_path:

        cache_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        temporary = cache_path.with_name(
            f".{cache_path.name}.{os.getpid()}.tmp"
        )

        try:

            if write_output:

                output_path.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                with output_path.open(
                    "w",
                    encoding="utf-8",
                ) as stream:
                    json.dump(
                        result,
                        stream,
                        separators=(",", ":"),
                    )

                shutil.copy2(
                    output_path,
                    temporary,
                )

            else:

                with temporary.open(
                    "w",
                    encoding="utf-8",
                ) as stream:
                    json.dump(
                        result,
                        stream,
                        separators=(",", ":"),
                    )

            os.replace(
                temporary,
                cache_path,
            )

        finally:
            temporary.unlink(missing_ok=True)

    elif write_output:

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with output_path.open(
            "w",
            encoding="utf-8",
        ) as stream:
            json.dump(
                result,
                stream,
                indent=2,
            )

    report(
        "complete",
        (
            f"DEX analysis complete: {dex_count} DEX files, "
            f"{len(functions)} functions, {len(edges)} edges"
        ),
    )

    return result, output_path
