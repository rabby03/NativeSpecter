import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from .elf import inspect_elf
from .ghidra import run_ghidra
from .radare2 import analyze_radare2
from .inventory import detect_findings
from .graph import (build_call_graph, build_candidate_graph, build_source_sink_graph,
                    build_unified_graph, build_behavior_subgraph, candidate_source_sink_paths,
                    minimal_source_sink_paths)
from .evidence import enrich_paths
from .apk import extract_native_libraries, prepare_apk_parts
from .exporters import compact_analysis, write_json
from .dex import analyze_dex
from .static_analysis import (bridge_edges,
                              resolve_jni_bridges, static_flow_summary)
from .cache_utils import shared_cache_dir
from .permission_map import load_permission_api


def _annotate_function_locations(functions, file_path, container=None, language=None):
    """Attach backend-independent location fields to function records."""
    file_path = str(Path(file_path).resolve()) if file_path else None
    container = container or (Path(file_path).name if file_path else None)
    for function in functions or []:
        if isinstance(function, str):
            continue
        function.setdefault("file", file_path)
        function.setdefault("container", container)
        if language:
            function.setdefault("language", language)
    return functions

def analyze_library(binary_path, output_dir, use_ghidra=False, sample_label=None,
                    sample_class=None, sample_family=None, ghidra_cache=None,
                    write_reports=True,
                    write_evidence=True, max_paths=None, path_cutoff=None,
                    native_backend="auto", native_cache=None, ghidra_timeout=180,
                    fast=True):
    binary_path = Path(binary_path).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    timings = {}
    started = time.perf_counter()

    stage_started = time.perf_counter()
    elf = inspect_elf(binary_path)
    timings["elf"] = round(time.perf_counter() - stage_started, 3)
    if write_evidence:
        write_json(elf, output_dir / "elf.json")

    native_data, native_error = None, None
    selected_backend = "elf_symbols_only"
    stage_started = time.perf_counter()
    if use_ghidra:
        native_data, native_error = run_ghidra(
            binary_path, output_dir / "ghidra_graph.json", cache_dir=ghidra_cache,
            fast=fast, timeout=ghidra_timeout,
        )
        if native_data:
            selected_backend = "ghidra"
    elif native_backend in {"auto", "radare2"}:
        native_data, native_error = analyze_radare2(
            binary_path, fast=fast,
            cache_dir=native_cache or (shared_cache_dir(output_dir) / "radare2"),
        )
        if native_data:
            selected_backend = "radare2"
    timings["native_backend"] = round(time.perf_counter() - stage_started, 3)

    functions = native_data.get("functions", []) if native_data else []
    _annotate_function_locations(functions, binary_path, Path(binary_path).name, "native")
    edges = native_data.get("edges", []) if native_data else []
    if not native_data:
        # Keep the command useful when Radare2/r2pipe cannot open a binary.
        # These symbols still participate in the unified graph and findings.
        imports = set(elf.get("imports", []))
        symbols = imports | set(elf.get("exports", []))
        functions = [{
            "name": name,
            "language": "native",
            "api_type": "native_or_legacy",
            "is_external": name in imports,
        } for name in sorted(symbols)]
        _annotate_function_locations(functions, binary_path, Path(binary_path).name, "native")
    findings = detect_findings(functions, elf.get("imports", []), elf.get("exports", []))
    stage_started = time.perf_counter()
    graph = build_call_graph(functions, edges, lightweight=fast)
    paths = minimal_source_sink_paths(candidate_source_sink_paths(
        graph, findings, cutoff=path_cutoff, max_paths=max_paths, minimal_only=True,
        # Keep local persistence/staging candidates in the report.  The
        # evidence scorer separately distinguishes private sinks from data
        # leaving the app/device; filtering them here made valid routes look
        # like "zero candidate paths" before scoring could run.
        require_data_exit=False, require_data_source=True, require_data_sink=True,
    ))
    paths = enrich_paths(paths)
    detection_paths = [
        path for path in paths
        if path.get("path_role") == "primary_detection"
    ]
    timings["paths"] = round(time.perf_counter() - stage_started, 3)
    # Keep the canonical graph in sync with the call graph used for route
    # discovery.  This preserves directed JNI boundaries instead of exposing
    # an empty/legacy-only graph to downstream consumers.
    unified_graph = build_unified_graph(
        functions, edges, fallback_file=str(binary_path),
        fallback_container=binary_path.name,
    )
    behavior_subgraph = build_behavior_subgraph(
        functions, edges, findings, paths=paths, apk_name=binary_path.name,
        permission_api_map=load_permission_api(),
    )

    result = {
        "schema_version": "0.2",
        "input": str(binary_path),
        "elf": elf,
        "backend": selected_backend,
        "native_backend": selected_backend,
        "native_backend_error": native_error,
        "sample_label": sample_label,
        "sample_class": sample_class,
        "sample_family": sample_family,
        "functions": functions,
        "edges": edges,
        "unified_graph": unified_graph,
        "behavior_subgraph": behavior_subgraph,
        "findings": findings,
        "candidate_paths": paths,
        "detection_paths": detection_paths,
        "candidate_graph": build_candidate_graph(paths),
        "source_sink_graph": build_source_sink_graph(paths),
        "static_flow": static_flow_summary(paths),
        "advanced_static": {},
        "statistics": {
            "function_count": len(functions),
            "edge_count": len(edges),
            "source_count": sum(f["kind"] == "source" for f in findings),
            "sink_count": sum(f["kind"] == "sink" for f in findings),
            "candidate_path_count": len(paths),
            "detection_path_count": len(detection_paths),
            "timings_seconds": {**timings, "total": round(time.perf_counter() - started, 3)},
        },
        "limitations": [
            "Symbol matches are candidates and do not establish malicious behavior.",
            "Call-graph reachability does not establish that source bytes reach a sink.",
            "Only routes with credible data-bearing external boundaries enter primary detection; review-only candidates remain available for inspection.",
            "Indirect calls and stripped/static symbols may be missed.",
            "Generic read/write/ioctl calls require resource and argument context."
        ]
    }
    result_path = output_dir / "modular" / "analysis" / "analysis.json"
    if write_reports:
        write_json(compact_analysis(result), result_path, compact=True)
    return result, result_path if write_reports else None


def analyze_apk(apk_path, output_dir, use_ghidra=False, sample_label=None,
                sample_class=None, sample_family=None,
                workers=None, max_paths=None,
                path_cutoff=None, native_backend="auto",
                ghidra_timeout=180, write_reports=True,
                fast=True):
    """Analyze Java/Dex and all native libraries into one fixed APK report."""
    apk_path = Path(apk_path).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    timings = {}
    started = time.perf_counter()
    cache_root = shared_cache_dir(output_dir)
    apk_parts = prepare_apk_parts(apk_path, output_dir, cache_dir=cache_root)
    stage_started = time.perf_counter()
    native_parts = []
    for part in apk_parts:
        native_parts.extend(
            (library, part.stem)
            for library in extract_native_libraries(
                part, output_dir / "extracted" / part.stem, cache_dir=cache_root
            )
        )
    libraries = [library for library, _part_name in native_parts]
    timings["extract_native"] = round(time.perf_counter() - stage_started, 3)
    stage_started = time.perf_counter()
    java_data = None
    java_path = None
    for index, part in enumerate(apk_parts):
        try:
            current, current_path = analyze_dex(
                part, output_dir / "parts" / part.stem,
                cache_dir=cache_root / "java", write_output=False,
            )
        except Exception:
            # A resource-only split may have a manifest but no DEX that
            # Androguard can analyze. The base APK remains mandatory; native
            # libraries from that split are still analyzed below.
            if index == 0:
                raise
            continue
        if java_data is None:
            java_data, java_path = current, current_path
        else:
            java_data["functions"].extend(current.get("functions", []))
            java_data["edges"].extend(current.get("edges", []))
            java_data["method_evidence"].update(current.get("method_evidence", {}))
    timings["dex"] = round(time.perf_counter() - stage_started, 3)

    # The core design intentionally uses NativeSpecter's own static graph and
    # catalog evidence.  External taint engines are not part of the analysis
    # contract and must not silently alter path scores or verdicts.

    functions = list(java_data.get("functions", []))
    _annotate_function_locations(functions, apk_path, "classes.dex", "java")
    edges = list(java_data.get("edges", []))
    findings = detect_findings(functions, [], [])
    native_reports = []
    ghidra_cache = cache_root / "ghidra"
    native_cache = cache_root / "radare2"

    def analyze_native(spec):
        library, part_name = spec
        library_name = Path(library).name
        report_dir = output_dir / "modular" / "native" / f"{part_name}__{library_name}"
        return analyze_library(
            library, report_dir, use_ghidra,
            ghidra_cache=ghidra_cache,
            write_reports=False, write_evidence=False, max_paths=max_paths,
            path_cutoff=path_cutoff, native_backend=native_backend,
            native_cache=native_cache, ghidra_timeout=ghidra_timeout,
            fast=fast,
        )[0]

    native_stage_started = time.perf_counter()
    if len(native_parts) > 1 and (workers or 0) != 1:
        default_workers = min(len(native_parts), max(1, int(os.environ.get("NATIVESPECTER_WORKERS", "2"))))
        with ThreadPoolExecutor(max_workers=workers or default_workers) as pool:
            native_reports = list(pool.map(analyze_native, native_parts))
    else:
        native_reports = [analyze_native(spec) for spec in native_parts]
    timings["native_libraries_wall"] = round(time.perf_counter() - native_stage_started, 3)

    for library, report in zip(libraries, native_reports):
        library_name = Path(library).name
        prefix = f"{library_name}:"
        native_names = set()
        for native_function in report.get("functions", []):
            name = native_function.get("name")
            if not name:
                continue
            native_names.add(name)
            record = dict(native_function)
            record.update({"name": prefix + name, "language": "native", "api_type": "native_or_legacy",
                           "file": library_name,
                           "container": library_name})
            functions.append(record)
        native_names.update(report.get("elf", {}).get("imports", []))
        native_names.update(report.get("elf", {}).get("exports", []))
        existing_native = {fn.get("name") for fn in functions if fn.get("language") == "native"}
        for name in native_names:
            qualified = prefix + name
            if qualified not in existing_native:
                functions.append({"name": qualified, "language": "native", "api_type": "native_or_legacy",
                                  "file": library_name,
                                  "container": library_name})
        for edge in report.get("edges", []):
            caller, callee = edge.get("caller"), edge.get("callee")
            if caller and callee:
                edges.append({**edge, "caller": prefix + caller, "callee": prefix + callee, "language": "native"})
        for finding in report.get("findings", []):
            finding = dict(finding)
            if finding.get("symbol"):
                finding["symbol"] = prefix + finding["symbol"]
            finding["file"] = library_name
            finding["container"] = library_name
            finding.pop("abi", None)
            findings.append(finding)
    timings["native_libraries"] = round(
        sum(report.get("statistics", {}).get("timings_seconds", {}).get("total", 0)
            for report in native_reports), 3
    )

    # Add explicit Java -> native edges for conventional JNI exports.  This
    # makes the cross-language boundary visible to graph consumers.
    native_functions = [fn for fn in functions if fn.get("language") == "native"]
    jni = resolve_jni_bridges(java_data.get("functions", []), native_functions,
                              method_evidence=java_data.get("method_evidence", {}),
                              include_instruction_evidence=True)
    jni_edges = bridge_edges(jni)
    edges.extend(jni_edges)

    stage_started = time.perf_counter()
    graph = build_call_graph(functions, edges, lightweight=True)
    paths = minimal_source_sink_paths(candidate_source_sink_paths(
        graph, findings, cutoff=path_cutoff, max_paths=max_paths, minimal_only=True,
        # Retain local file/preferences/database/native-buffer routes so the
        # scorer can rank staging evidence instead of silently dropping it.
        require_data_exit=False, require_data_source=True, require_data_sink=True,
    ))
    paths = enrich_paths(
        paths,
        java_data.get("method_evidence", {}),
        {"permissions": java_data.get("permissions", []),
         "components": java_data.get("manifest", {}).get("components", [])},
    )
    detection_paths = [
        path for path in paths
        if path.get("path_role") == "primary_detection"
    ]
    timings["graph_and_paths"] = round(time.perf_counter() - stage_started, 3)
    static_features = {}
    # ``edges`` already contains native calls plus the resolved JNI bridge
    # edges.  Build the public unified graph from that complete directed set
    # so Java->native and native->Java transitions remain distinct.
    unified_graph = build_unified_graph(
        functions, edges, fallback_file=str(apk_path),
        fallback_container=apk_path.name,
    )
    behavior_subgraph = build_behavior_subgraph(
        functions, edges, findings, permissions=java_data.get("permissions", []),
        components=java_data.get("manifest", {}).get("components", []),
        paths=paths, apk_name=apk_path.name,
        permission_api_map=load_permission_api(),
    )
    result = {
        "schema_version": "0.3",
        "input": str(apk_path),
        "backend": "androguard_plus_ghidra" if use_ghidra else "androguard_plus_native",
        "native_backend": sorted({
            report.get("native_backend", report.get("backend", "elf_symbols_only"))
            for report in native_reports
        }),
        "training_sample": any(value is not None for value in (sample_label, sample_class, sample_family)),
        "sample_label": sample_label,
        "sample_class": sample_class,
        "sample_family": sample_family,
        "java_graph": str(java_path),
        "manifest": java_data.get("manifest", {}),
        "permissions": java_data.get("permissions", []),
        "apk_parts": [str(part) for part in apk_parts],
        "native_libraries": [Path(r.get("input", "native")).name for r in native_reports],
        "functions": functions,
        "edges": edges,
        "unified_graph": unified_graph,
        "behavior_subgraph": behavior_subgraph,
        "findings": findings,
        "candidate_paths": paths,
        "detection_paths": detection_paths,
        "candidate_graph": build_candidate_graph(paths),
        "source_sink_graph": build_source_sink_graph(paths),
        "jni": jni,
        "static_features": static_features,
        "static_flow": static_flow_summary(paths),
        "advanced_static": {},
        "statistics": {
            "function_count": len(functions),
            "edge_count": len(edges),
            "source_count": sum(f["kind"] == "source" for f in findings),
            "sink_count": sum(f["kind"] == "sink" for f in findings),
            "candidate_path_count": len(paths),
            "detection_path_count": len(detection_paths),
            "timings_seconds": {**timings, "total": round(time.perf_counter() - started, 3)},
        },
        "limitations": [
            "Paths are call-graph candidates and do not prove byte-level taint flow.",
            "Only credible data-bearing external routes enter primary detection; review-only candidates remain available for inspection.",
            "JNI registration and dynamically generated calls may require manual correlation.",
            "Fast Radare2 mode recovers direct native calls; stripped and dynamically generated calls may remain unresolved.",
        ],
    }
    if write_reports:
        write_json(compact_analysis(result),
                   output_dir / "modular" / "analysis" / "analysis.json", compact=True)
    return result, output_dir / "modular" / "analysis" / "analysis.json"
