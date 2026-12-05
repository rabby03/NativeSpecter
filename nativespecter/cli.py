import argparse
import json
from pathlib import Path
from . import __version__
from .elf import inspect_elf
from .analyzer import analyze_library, analyze_apk
from .exporters import write_dot, write_html, write_json

def main():
    parser = argparse.ArgumentParser(prog="nativespecter", description="Native-only Android ELF analysis")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    p = commands.add_parser("inspect", help="Inspect ELF metadata and dynamic symbols")
    p.add_argument("elf")

    p = commands.add_parser("analyze", help="Analyze a .so or extract/analyze native libraries from APK")
    p.add_argument("input")
    p.add_argument("--out", default="nativespecter-results")
    p.add_argument("--no-ghidra", action="store_true")
    p.add_argument(
        "--fast", action="store_true",
        help="Run lightweight static analysis with compact Ghidra recovery and no instruction payloads",
    )
    p.add_argument("--workers", type=int, help="Parallel native ABI workers for APK analysis")
    p.add_argument(
        "--max-paths", type=int,
        help="Optional maximum candidate paths to emit; omit to keep all semantic matches",
    )
    p.add_argument(
        "--path-cutoff", type=int, default=12,
        help="Maximum call-graph hops searched for candidate paths (default: 12)",
    )
    p.add_argument(
        "--set-label",
        choices=["benign", "malicious", "suspicious", "needs_review"],
        help="Attach a user-supplied training label to this analysis sample",
    )
    p.add_argument(
        "--set-class",
        dest="sample_class",
        help="Attach a user-supplied class to this analysis sample",
    )
    p.add_argument(
        "--set-family",
        dest="sample_family",
        help="Attach a user-supplied family to this analysis sample",
    )

    p = commands.add_parser("sources-sinks", help="List source/sink symbol matches")
    p.add_argument("analysis_json")

    p = commands.add_parser("paths", help="List candidate source-to-sink call paths")
    p.add_argument("analysis_json")
    p.add_argument("--max-paths", type=int)
    p.add_argument("--cutoff", type=int, default=12)
    p.add_argument(
        "--by-category", action="store_true",
        help="Group displayed paths by sink behavior category",
    )
    p.add_argument(
        "--by-api", action="store_true",
        help="Group displayed paths by sink API and report source API counts",
    )

    p = commands.add_parser("graph", help="Export call graph as HTML or DOT")
    p.add_argument("analysis_json")
    p.add_argument("--format", choices=["html", "dot"], default="html")
    p.add_argument("--out", default="callgraph.html")

    p = commands.add_parser("export", help="Export normalized analysis JSON or DOT")
    p.add_argument("analysis_json")
    p.add_argument("--format", choices=["json", "dot"], default="json")
    p.add_argument("--out", default="analysis-export.json")

    p = commands.add_parser("inventory", help="Display built-in source/sink inventory")
    p.add_argument("--kind", choices=["sources", "sinks", "all"], default="all")

    args = parser.parse_args()

    if args.command == "inspect":
        print(json.dumps(inspect_elf(args.elf), indent=2))
        return

    if args.command == "analyze":
        input_path = Path(args.input)
        out_dir = Path(args.out)
        if input_path.suffix.lower() == ".apk":
            result, result_path = analyze_apk(
                input_path, out_dir, not args.no_ghidra, args.set_label,
                args.sample_class, args.sample_family,
                args.fast, not args.fast, args.workers, args.max_paths, args.path_cutoff,
            )
            stats = result["statistics"]
            print(f"[+] {input_path}")
            print(f"    Analysis: {result_path}")
            print(f"    Source/sink: {out_dir / 'modular' / 'findings' / 'source_sink.json'}")
            if not args.fast:
                print(f"    Graph: {out_dir / 'modular' / 'graphs' / 'graph.html'}")
            print(f"    Functions={stats['function_count']} Edges={stats['edge_count']} "
                  f"Sources={stats['source_count']} Sinks={stats['sink_count']} "
                  f"CandidatePaths={stats.get('candidate_path_count', 0)}")
            return
        else:
            libraries = [str(input_path)]
        for library in libraries:
            result_dir = out_dir / "modular" / "native" / Path(library).parent.name / Path(library).stem
            result, result_path = analyze_library(
                library, result_dir, not args.no_ghidra, args.set_label,
                args.sample_class, args.sample_family,
                fast=args.fast, write_graphs=not args.fast, max_paths=args.max_paths,
                path_cutoff=args.path_cutoff,
            )
            stats = result["statistics"]
            print(f"[+] {library}")
            print(f"    JSON: {result_path}")
            print(f"    Functions={stats['function_count']} Edges={stats['edge_count']} "
                  f"Sources={stats['source_count']} Sinks={stats['sink_count']} "
                  f"CandidatePaths={stats['candidate_path_count']}")
        return

    if args.command == "inventory":
        from .inventory import load_inventory
        data = {}
        if args.kind in ("sources", "all"):
            data["sources"] = load_inventory("sources")
        if args.kind in ("sinks", "all"):
            data["sinks"] = load_inventory("sinks")
        print(json.dumps(data, indent=2))
        return

    with open(args.analysis_json, encoding="utf-8") as stream:
        result = json.load(stream)

    if args.command == "sources-sinks":
        print(json.dumps(result.get("findings", []), indent=2))
    elif args.command == "paths":
        paths = result.get("candidate_paths", [])
        if args.max_paths is not None:
            paths = paths[:max(0, args.max_paths)]
        if args.by_category or args.by_api:
            grouped = {}
            for path in paths:
                sink = path.get("sink", {}) if isinstance(path, dict) else {}
                category = sink.get("category") or "uncategorized"
                api = sink.get("api") or sink.get("symbol") or "unknown_api"
                if args.by_category and args.by_api:
                    grouped.setdefault(category, {}).setdefault(api, []).append(path)
                elif args.by_category:
                    grouped.setdefault(category, []).append(path)
                else:
                    grouped.setdefault(api, []).append(path)
            source_api_counts = {}
            for path in paths:
                source = path.get("source", {}) if isinstance(path, dict) else {}
                api = source.get("api") or source.get("symbol") or "unknown_api"
                source_api_counts[api] = source_api_counts.get(api, 0) + 1
            if args.by_category and args.by_api:
                print(json.dumps({
                    "category_api_counts": {
                        category: {
                            api: len(grouped[category][api])
                            for api in sorted(grouped[category])
                        }
                        for category in sorted(grouped)
                    },
                    "categories": {
                        category: {
                            api: grouped[category][api]
                            for api in sorted(grouped[category])
                        }
                        for category in sorted(grouped)
                    },
                    "source_api_counts": dict(sorted(source_api_counts.items())),
                }, indent=2))
            elif args.by_api:
                print(json.dumps({
                    "api_counts": {
                        api: len(grouped[api]) for api in sorted(grouped)
                    },
                    "apis": {
                        api: grouped[api] for api in sorted(grouped)
                    },
                    "source_api_counts": dict(sorted(source_api_counts.items())),
                }, indent=2))
            else:
                print(json.dumps({
                    "category_counts": {
                        category: len(grouped[category])
                        for category in sorted(grouped)
                    },
                    "categories": {
                        category: grouped[category]
                        for category in sorted(grouped)
                    },
                }, indent=2))
        else:
            print(json.dumps(paths, indent=2))
    elif args.command == "graph":
        if args.format == "html":
            write_html(result, args.out)
        else:
            write_dot(result, args.out)
        print(f"[+] Graph exported: {args.out}")
    elif args.command == "export":
        if args.format == "json":
            write_json(result, args.out)
        else:
            write_dot(result, args.out)
        print(f"[+] Exported: {args.out}")
if __name__ == "__main__":
    main()
