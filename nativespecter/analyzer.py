import json
from pathlib import Path
from .elf import inspect_elf
from .ghidra import run_ghidra
from .inventory import detect_findings
from .graph import build_call_graph, candidate_source_sink_paths

def analyze_library(binary_path, output_dir, use_ghidra=True):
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
    paths = candidate_source_sink_paths(graph, findings)

    result = {
        "schema_version": "0.2",
        "input": str(binary_path),
        "elf": elf,
        "backend": "ghidra" if ghidra_data else "elf_symbols_only",
        "ghidra_error": ghidra_error,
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
