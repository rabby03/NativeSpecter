import argparse, json, os, sys, zipfile
from pathlib import Path
from .elf import inspect_elf
from .analysis import analyze_binary, extract_native_libraries
from .visualize import load_result, export_graph
from .inventory import load_inventory

def main():
    parser = argparse.ArgumentParser(prog="nativespecter", description="Native Android ELF source-sink analyzer")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect ELF metadata and symbols")
    p_inspect.add_argument("binary")

    p_analyze = sub.add_parser("analyze", help="Analyze an ELF .so or extract/analyze APK native libraries")
    p_analyze.add_argument("input")
    p_analyze.add_argument("--out", default="nativespecter-output")
    p_analyze.add_argument("--no-ghidra", action="store_true")

    p_ss = sub.add_parser("sources-sinks", help="Show source/sink findings from analysis JSON")
    p_ss.add_argument("analysis_json")

    p_paths = sub.add_parser("paths", help="Show candidate source-to-sink call paths")
    p_paths.add_argument("analysis_json")

    p_graph = sub.add_parser("graph", help="Export function call graph")
    p_graph.add_argument("analysis_json")
    p_graph.add_argument("--format", choices=["html", "dot"], default="html")
    p_graph.add_argument("--out", default="callgraph.html")

    p_export = sub.add_parser("export", help="Export analysis JSON or DOT")
    p_export.add_argument("analysis_json")
    p_export.add_argument("--format", choices=["json", "dot"], default="json")
    p_export.add_argument("--out", default="analysis-export.json")

    args = parser.parse_args()

    if args.command == "inspect":
        print(json.dumps(inspect_elf(args.binary), indent=2))
    elif args.command == "analyze":
        inp = Path(args.input)
        binaries = extract_native_libraries(str(inp), args.out) if inp.suffix.lower() == ".apk" else [str(inp)]
        if not binaries:
            print("No lib/<abi>/*.so libraries found in APK.", file=sys.stderr); sys.exit(2)
        for binary in binaries:
            subdir = Path(args.out) / Path(binary).parent.name / Path(binary).stem
            result, out = analyze_binary(binary, subdir, not args.no_ghidra)
            print("Analyzed:", binary)
            print("JSON:", out)
            print("Functions:", len(result["functions"]), "Edges:", len(result["edges"]), "Findings:", len(result["findings"]))
    elif args.command == "sources-sinks":
        r = load_result(args.analysis_json)
        print(json.dumps(r.get("findings", []), indent=2))
    elif args.command == "paths":
        r = load_result(args.analysis_json)
        print(json.dumps(r.get("candidate_paths", []), indent=2))
    elif args.command == "graph":
        export_graph(load_result(args.analysis_json), args.format, args.out)
        print("Graph exported:", args.out)
    elif args.command == "export":
        r = load_result(args.analysis_json)
        if args.format == "json":
            with open(args.out, "w", encoding="utf-8") as f: json.dump(r, f, indent=2)
        else:
            export_graph(r, "dot", args.out)
        print("Exported:", args.out)

if __name__ == "__main__":
    main()
