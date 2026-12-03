import json
from pathlib import Path
from .elf import inspect_elf
from .ghidra import run_ghidra
from .inventory import detect_findings
from .graph import build_call_graph, candidate_source_sink_paths, minimal_source_sink_paths
from .evidence import compact_suspicious_path, enrich_paths, label_template
from .apk import extract_native_libraries
from .exporters import write_dot, write_html
from .dex import analyze_dex

def analyze_library(binary_path, output_dir, use_ghidra=True, sample_label=None,
                    sample_class=None, sample_family=None):
    binary_path = Path(binary_path).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    elf = inspect_elf(binary_path)
    with (output_dir / "elf.json").open("w", encoding="utf-8") as stream:
        json.dump(elf, stream, indent=2)

    ghidra_data, ghidra_error = None, None
    if use_ghidra:
        ghidra_data, ghidra_error = run_ghidra(binary_path, output_dir / "ghidra_graph.json")

    functions = ghidra_data.get("functions", []) if ghidra_data else []
    edges = ghidra_data.get("edges", []) if ghidra_data else []
    findings = detect_findings(functions, elf.get("imports", []), elf.get("exports", []))
    graph = build_call_graph(functions, edges)
    paths = minimal_source_sink_paths(candidate_source_sink_paths(graph, findings))

    result = {
        "schema_version": "0.2",
        "input": str(binary_path),
        "elf": elf,
        "backend": "ghidra" if ghidra_data else "elf_symbols_only",
        "ghidra_error": ghidra_error,
        "sample_label": sample_label,
        "sample_class": sample_class,
        "sample_family": sample_family,
        "functions": functions,
        "edges": edges,
        "findings": findings,
        "candidate_paths": paths,
        "statistics": {
            "function_count": len(functions),
            "edge_count": len(edges),
            "source_count": sum(f["kind"] == "source" for f in findings),
            "sink_count": sum(f["kind"] == "sink" for f in findings),
            "candidate_path_count": len(paths),
        },
        "limitations": [
            "Symbol matches are candidates and do not establish malicious behavior.",
            "Call-graph reachability does not establish that source bytes reach a sink.",
            "Indirect calls and stripped/static symbols may be missed.",
            "Generic read/write/ioctl calls require resource and argument context."
        ]
    }
    result_path = output_dir / "analysis.json"
    with result_path.open("w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    return result, result_path


def analyze_apk(apk_path, output_dir, use_ghidra=True, sample_label=None,
                sample_class=None, sample_family=None):
    """Analyze Java/Dex and all native libraries into one fixed APK report."""
    apk_path = Path(apk_path).resolve()
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    libraries = extract_native_libraries(apk_path, output_dir)
    java_data, java_path = analyze_dex(apk_path, output_dir)

    functions = list(java_data.get("functions", []))
    edges = list(java_data.get("edges", []))
    findings = detect_findings(functions, [], [])
    native_reports = []

    for library in libraries:
        abi = Path(library).parent.name
        report_dir = output_dir / abi / Path(library).stem
        report, _ = analyze_library(library, report_dir, use_ghidra)
        native_reports.append(report)

        prefix = f"native:{abi}:"
        native_names = {fn.get("name") for fn in report.get("functions", []) if fn.get("name")}
        native_names.update(report.get("elf", {}).get("imports", []))
        native_names.update(report.get("elf", {}).get("exports", []))
        for name in native_names:
            functions.append({"name": prefix + name, "language": "native", "api_type": "native_or_legacy"})
        for edge in report.get("edges", []):
            caller, callee = edge.get("caller"), edge.get("callee")
            if caller and callee:
                edges.append({**edge, "caller": prefix + caller, "callee": prefix + callee, "language": "native"})
        for finding in report.get("findings", []):
            finding = dict(finding)
            finding["symbol"] = prefix + finding["symbol"]
            findings.append(finding)

    graph = build_call_graph(functions, edges)
    paths = minimal_source_sink_paths(candidate_source_sink_paths(graph, findings))
    paths = enrich_paths(
        paths,
        java_data.get("method_evidence", {}),
        java_data.get("manifest", {"permissions": [], "components": []}),
    )
    result = {
        "schema_version": "0.3",
        "input": str(apk_path),
        "backend": "androguard_plus_ghidra" if use_ghidra else "androguard_plus_elf",
        "training_sample": any(value is not None for value in (sample_label, sample_class, sample_family)),
        "sample_label": sample_label,
        "sample_class": sample_class,
        "sample_family": sample_family,
        "java_graph": str(java_path),
        "manifest": java_data.get("manifest", {}),
        "permissions": java_data.get("permissions", []),
        "native_libraries": [r.get("input") for r in native_reports],
        "functions": functions,
        "edges": edges,
        "findings": findings,
        "candidate_paths": paths,
        "statistics": {
            "function_count": len(functions),
            "edge_count": len(edges),
            "source_count": sum(f["kind"] == "source" for f in findings),
            "sink_count": sum(f["kind"] == "sink" for f in findings),
            "candidate_path_count": len(paths),
        },
        "limitations": [
            "Paths are call-graph candidates and do not prove byte-level taint flow.",
            "JNI registration and indirect native calls may require manual correlation.",
            "Native graph coverage depends on Ghidra recovery and ABI support.",
        ],
    }
    with (output_dir / "analysis.json").open("w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    with (output_dir / "source_sink.json").open("w", encoding="utf-8") as stream:
        json.dump({
            "input": str(apk_path),
            "backend": result["backend"],
            "training_sample": result["training_sample"],
            "sample_label": sample_label,
            "sample_class": sample_class,
            "sample_family": sample_family,
            "manifest": result["manifest"],
            "permissions": result["permissions"],
            "sources": [f for f in findings if f["kind"] == "source"],
            "sinks": [f for f in findings if f["kind"] == "sink"],
            "paths": paths,
        }, stream, indent=2)
    suspicious_paths = [compact_suspicious_path(path) for path in paths]
    suspicious_result = {
            "schema_version": "0.1",
            "input": str(apk_path),
            "backend": result["backend"],
            "training_sample": result["training_sample"],
            "sample_label": sample_label,
            "sample_class": sample_class,
            "sample_family": sample_family,
            "manifest": result["manifest"],
            "permissions": result["permissions"],
            "classification": "potential_malicious_activity",
            "description": "Sensitive source-to-sink routes that may indicate malware activity.",
            "source_count": result["statistics"]["source_count"],
            "sink_count": result["statistics"]["sink_count"],
            "candidate_path_count": len(suspicious_paths),
            "paths": suspicious_paths,
    }
    with (output_dir / "suspicous_source_to_sink.json").open("w", encoding="utf-8") as stream:
        json.dump(suspicious_result, stream, indent=2)
    with (output_dir / "labels.json").open("w", encoding="utf-8") as stream:
        json.dump(label_template(suspicious_paths, sample_label, sample_class, sample_family), stream, indent=2)
    write_dot(suspicious_result, output_dir / "suspicous_source_to_sink.dot")
    try:
        write_html(suspicious_result, output_dir / "suspicous_source_to_sink.html")
    except RuntimeError:
        pass
    with (output_dir / "graph.json").open("w", encoding="utf-8") as stream:
        json.dump({"functions": functions, "edges": edges}, stream, indent=2)
    write_dot(result, output_dir / "graph.dot")
    try:
        write_html(result, output_dir / "graph.html")
    except RuntimeError:
        pass
    return result, output_dir / "analysis.json"
