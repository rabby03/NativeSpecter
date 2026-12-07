import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from .elf import inspect_elf
from .ghidra import run_ghidra
from .radare2 import analyze_radare2
from .inventory import detect_findings
from .graph import (build_call_graph, build_candidate_graph, build_source_sink_graph,
                    build_unified_graph, candidate_source_sink_paths,
                    minimal_source_sink_paths)
from .evidence import compact_suspicious_path, enrich_paths, label_template
from .apk import extract_native_libraries
from .exporters import (canonical_analysis, compact_analysis, compact_finding,
                        write_dot, write_html, write_json)
from .dex import analyze_dex
from .static_analysis import (bridge_edges,
                              resolve_jni_bridges, static_flow_summary)
from .report_outputs import write_extended_outputs
from .cache_utils import shared_cache_dir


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
                    fast=True, write_graphs=False, write_reports=True,
                    write_evidence=True, max_paths=None, path_cutoff=None,
                    native_backend="auto", native_cache=None):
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
            fast=fast,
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
        require_data_exit=True, require_data_source=True, require_data_sink=True,
    ))
    paths = enrich_paths(paths)
    timings["paths"] = round(time.perf_counter() - stage_started, 3)
    unified_graph = ({} if fast else
                     build_unified_graph(functions, edges, fallback_file=binary_path,
                                         fallback_container=binary_path.name))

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
        "findings": findings,
        "candidate_paths": paths,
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
            "timings_seconds": {**timings, "total": round(time.perf_counter() - started, 3)},
        },
        "limitations": [
            "Symbol matches are candidates and do not establish malicious behavior.",
            "Call-graph reachability does not establish that source bytes reach a sink.",
            "Indirect calls and stripped/static symbols may be missed.",
            "Generic read/write/ioctl calls require resource and argument context."
        ]
    }
    result_path = output_dir / "modular" / "analysis" / "analysis.json"
    if write_reports:
        write_json(compact_analysis(result) if fast else canonical_analysis(result), result_path,
                   compact=fast)
        write_extended_outputs(result, output_dir, compact=fast)
    return result, result_path if write_reports else None


def analyze_apk(apk_path, output_dir, use_ghidra=False, sample_label=None,
                sample_class=None, sample_family=None,
                fast=True, write_graphs=False, workers=None, max_paths=None,
                path_cutoff=None, native_backend="auto"):
    """Analyze Java/Dex and all native libraries into one fixed APK report."""
    apk_path = Path(apk_path).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    timings = {}
    started = time.perf_counter()
    cache_root = shared_cache_dir(output_dir)
    stage_started = time.perf_counter()
    libraries = extract_native_libraries(apk_path, output_dir, cache_dir=cache_root)
    timings["extract_native"] = round(time.perf_counter() - stage_started, 3)
    stage_started = time.perf_counter()
    java_data, java_path = analyze_dex(
        apk_path, output_dir, cache_dir=cache_root / "java",
        write_output=not fast,
    )
    timings["dex"] = round(time.perf_counter() - stage_started, 3)

    functions = list(java_data.get("functions", []))
    _annotate_function_locations(functions, apk_path, "classes.dex", "java")
    edges = list(java_data.get("edges", []))
    findings = detect_findings(functions, [], [])
    native_reports = []
    ghidra_cache = cache_root / "ghidra"
    native_cache = cache_root / "radare2"

    def analyze_native(library):
        library_name = Path(library).name
        report_dir = output_dir / "modular" / "native" / library_name
        return analyze_library(
            library, report_dir, use_ghidra,
            ghidra_cache=ghidra_cache, fast=fast, write_graphs=write_graphs,
            write_reports=False, write_evidence=True, max_paths=max_paths,
            path_cutoff=path_cutoff, native_backend=native_backend,
            native_cache=native_cache,
        )[0]

    native_stage_started = time.perf_counter()
    if len(libraries) > 1 and (workers or 0) != 1:
        default_workers = min(len(libraries), max(1, int(os.environ.get("NATIVESPECTER_WORKERS", "2"))))
        with ThreadPoolExecutor(max_workers=workers or default_workers) as pool:
            native_reports = list(pool.map(analyze_native, libraries))
    else:
        native_reports = [analyze_native(library) for library in libraries]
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
    graph = build_call_graph(functions, edges, lightweight=fast)
    paths = minimal_source_sink_paths(candidate_source_sink_paths(
        graph, findings, cutoff=path_cutoff, max_paths=max_paths, minimal_only=True,
        require_data_exit=True, require_data_source=True, require_data_sink=True,
    ))
    paths = enrich_paths(
        paths,
        java_data.get("method_evidence", {}),
        {"permissions": java_data.get("permissions", []),
         "components": java_data.get("manifest", {}).get("components", [])},
    )
    timings["graph_and_paths"] = round(time.perf_counter() - stage_started, 3)
    static_features = {}
    unified_graph = ({} if fast else
                     build_unified_graph(functions, edges, fallback_file=apk_path,
                                         fallback_container=apk_path.name))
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
        "native_libraries": [Path(r.get("input", "native")).name for r in native_reports],
        "functions": functions,
        "edges": edges,
        "unified_graph": unified_graph,
        "findings": findings,
        "candidate_paths": paths,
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
            "timings_seconds": {**timings, "total": round(time.perf_counter() - started, 3)},
        },
        "limitations": [
            "Paths are call-graph candidates and do not prove byte-level taint flow.",
            "JNI registration and dynamically generated calls may require manual correlation.",
            "Fast Radare2 mode recovers direct native calls; stripped and dynamically generated calls may remain unresolved.",
        ],
    }
    write_json(compact_analysis(result) if fast else canonical_analysis(result),
               output_dir / "modular" / "analysis" / "analysis.json", compact=fast)
    suspicious_paths = [compact_suspicious_path(path) for path in paths]
    source_records = [compact_finding(f) for f in findings] if fast else findings
    path_records = suspicious_paths if fast else paths
    write_json({
            "input": str(apk_path),
            "backend": result["backend"],
            "training_sample": result["training_sample"],
            "sample_label": sample_label,
            "sample_class": sample_class,
            "sample_family": sample_family,
            "manifest": result["manifest"],
            "native_backend": result["native_backend"],
            "jni": {} if fast else result["jni"],
            "static_features": {} if fast else result["static_features"],
            "static_flow": result["static_flow"],
            "sources": [f for f in source_records if f["kind"] == "source"],
            "sinks": [f for f in source_records if f["kind"] == "sink"],
            "paths": path_records,
            "candidate_graph": result["candidate_graph"],
            "source_sink_graph": result["source_sink_graph"],
        }, output_dir / "modular" / "findings" / "source_sink.json", compact=fast)
    write_json(label_template(suspicious_paths, sample_label, sample_class, sample_family),
               output_dir / "modular" / "training" / "labels.json", compact=fast)
    if write_graphs:
        suspicious_graph = {
            "classification": "potential_malicious_activity",
            "paths": suspicious_paths,
        }
        write_dot(suspicious_graph, output_dir / "modular" / "graphs" / "suspicious_source_to_sink.dot")
        try:
            write_html(suspicious_graph, output_dir / "modular" / "graphs" / "suspicious_source_to_sink.html")
        except RuntimeError:
            pass
    if not fast:
        write_json({"functions": functions, "edges": edges,
                    "unified_graph": unified_graph}, output_dir / "modular" / "graphs" / "graph.json")
    if write_graphs:
        write_dot(result, output_dir / "modular" / "graphs" / "graph.dot")
        try:
            write_html(result, output_dir / "modular" / "graphs" / "graph.html")
        except RuntimeError:
            pass
    write_extended_outputs(result, output_dir, native_reports, compact=fast)
    return result, output_dir / "modular" / "analysis" / "analysis.json"
