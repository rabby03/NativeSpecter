
from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path

from . import __version__
from .exporters import write_json
from .analyzer import analyze_apk, analyze_library


CANONICAL_ANALYSIS_KEYS = (
    "findings",
    "functions",
    "edges",
    "unified_graph",
    "candidate_paths",
    "candidate_graph",
    "behavior_subgraph",
    "permissions",
    "components",
)


def validate_analysis_structure(analysis):
    """Validate the complete canonical analysis structure."""

    if not isinstance(analysis, dict):
        raise TypeError("Analysis must be a dictionary.")

    missing = [
        key
        for key in CANONICAL_ANALYSIS_KEYS
        if key not in analysis
    ]

    if missing:
        raise ValueError(
            "Analysis is missing required canonical fields: "
            + ", ".join(missing)
        )

    expected_types = {
        "findings": list,
        "functions": list,
        "edges": list,
        "unified_graph": dict,
        "candidate_paths": list,
        "candidate_graph": dict,
        "behavior_subgraph": dict,
        "permissions": list,
        "components": list,
    }

    for key, expected_type in expected_types.items():
        if not isinstance(analysis[key], expected_type):
            raise TypeError(
                f"Canonical field '{key}' must be "
                f"{expected_type.__name__}, got "
                f"{type(analysis[key]).__name__}."
            )

    return analysis


def load_analysis_json(path, validate=True):
    """Load a canonical or compact analysis from a file or project folder.

    Project folders commonly contain ``modular/analysis`` rather than a
    report at their root. Prefer the canonical report when present and fall
    back to the compact training report when that is the only saved output.
    """

    path = Path(path)
    requested_path = path

    if path.is_dir():
        candidates = (
            path / "modular" / "analysis" / "analysis.json",
            path / "modular" / "analysis" / "analysis.json.gz",
            path / "modular" / "analysis" / "training.json",
        )
        path = next((candidate for candidate in candidates if candidate.is_file()), None)
        if path is None:
            raise FileNotFoundError(
                f"No analysis.json or training.json found in project: {requested_path}"
            )

    if not path.is_file():
        raise FileNotFoundError(f"Analysis file does not exist: {path}")

    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as stream:
        analysis = json.load(stream)

    if validate and not _is_training_view(analysis):
        validate_analysis_structure(analysis)

    return analysis


def _is_training_view(analysis):
    """Return whether *analysis* has the compact training-report shape."""
    return (
        isinstance(analysis, dict)
        and isinstance(analysis.get("behavior_subgraph"), dict)
        and isinstance(analysis.get("candidate_graph"), dict)
        and isinstance(analysis.get("candidate_paths"), list)
        and isinstance(analysis.get("findings", []), list)
        and "functions" not in analysis
        and "unified_graph" not in analysis
    )


def print_analysis_summary(input_path, result, result_path):
    """Print common analysis statistics."""

    stats = result.get("statistics", {})

    print(f"[+] {input_path}")
    print(f"    Analysis: {result_path}")

    print(
        f"    Functions={stats.get('function_count', len(result.get('functions', [])))} "
        f"Edges={stats.get('edge_count', len(result.get('edges', [])))} "
        f"Sources={stats.get('source_count', 0)} "
        f"Sinks={stats.get('sink_count', 0)} "
        f"CandidatePaths={stats.get('candidate_path_count', len(result.get('candidate_paths', [])))}"
    )

    timing = stats.get("timings_seconds", {})

    if timing:
        print(
            "    Timing="
            + ", ".join(
                f"{key}={value:.3f}s"
                for key, value in timing.items()
            )
        )


def build_parser():
    parser = argparse.ArgumentParser(
        prog="nativespecter",
        description="Hybrid Java/native Android application analysis",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    # Analyze APK or native library.
    p = commands.add_parser(
        "analyze",
        help="Analyze an APK, Android package, or native library",
    )

    p.add_argument("input")
    p.add_argument(
        "--out",
        default="nativespecter-results",
    )
    p.add_argument(
        "--workers",
        type=int,
        help="Parallel native-analysis workers",
    )
    p.add_argument(
        "--gzip",
        action="store_true",
        help="Write the complete report as analysis.json.gz",
    )
    p.add_argument(
        "--max-paths",
        type=int,
        default=None,
        help="Maximum candidate paths to retain; omitted means unlimited",
    )
    p.add_argument(
        "--path-cutoff",
        type=int,
        default=None,
        help="Maximum call-context hops per candidate path",
    )
    p.add_argument(
        "--taint-enabled",
        action="store_true",
        help="Filter source/sink paths using taint-flow edges",
    )
    p.add_argument(
        "--set-label",
        choices=[
            "benign",
            "malicious",
            "suspicious",
            "needs_review",
        ],
    )
    p.add_argument(
        "--set-class",
        dest="sample_class",
    )
    p.add_argument(
        "--set-family",
        dest="sample_family",
    )

    # Source/sink findings.
    p = commands.add_parser(
        "sources-sinks",
        help="List source and sink findings",
    )
    p.add_argument("analysis_json")

    # Candidate paths.
    p = commands.add_parser(
        "paths",
        help="List candidate source-to-sink call paths",
    )
    p.add_argument("analysis_json")
    p.add_argument(
        "--max-paths",
        type=int,
        default=None,
        help="Limit displayed paths only",
    )
    p.add_argument(
        "--by-category",
        action="store_true",
    )
    p.add_argument(
        "--by-api",
        action="store_true",
    )

    # Export.
    p = commands.add_parser(
        "export",
        help="Export canonical analysis JSON",
    )
    p.add_argument("analysis_json")
    p.add_argument(
        "--out",
        default="analysis-export.json",
    )

    # Inventory.
    p = commands.add_parser(
        "inventory",
        help="Display source/sink inventory",
    )
    p.add_argument(
        "--kind",
        choices=["sources", "sinks", "all"],
        default="all",
    )

    # Classification.
    p = commands.add_parser(
        "classify",
        help="Classify an analysis and score candidate paths",
    )
    p.add_argument("analysis_json")
    p.add_argument("--model", required=True)
    p.add_argument("--threshold", type=float, default=None)
    p.add_argument("--device", default="cpu")

    # Evidence calibration.
    p = commands.add_parser(
        "calibrate-evidence",
        help="Fit an evidence calibration curve",
    )
    p.add_argument("input")
    p.add_argument(
        "--out",
        default="evidence-calibration.json",
    )

    return parser


def command_analyze(args):
    """Run the existing APK/library analysis pipeline."""


    input_path = Path(args.input).resolve()
    output_dir = Path(args.out)

    supported_packages = {
        ".apk",
        ".xapk",
        ".xpk",
        ".apks",
        ".apkm",
    }

    if not input_path.is_file():
        raise FileNotFoundError(
            f"Input file does not exist: {input_path}"
        )

    common_options = {
        "sample_label": args.set_label,
        "sample_class": args.sample_class,
        "sample_family": args.sample_family,
        "max_paths": (
            None if getattr(args, "max_paths", None) is None
            or getattr(args, "max_paths", None) < 0
            else getattr(args, "max_paths")
        ),
        "path_cutoff": getattr(args, "path_cutoff", None),
        "taint_enabled": getattr(args, "taint_enabled", False),
        "compress": getattr(args, "gzip", False),
    }

    if input_path.suffix.lower() in supported_packages:
        result, result_path = analyze_apk(
            input_path,
            output_dir,
            workers=args.workers,
            **common_options,
        )
    elif input_path.suffix.lower() == ".so":
        result_dir = (
            output_dir
            / "modular"
            / "native"
            / input_path.name
        )

        result, result_path = analyze_library(
            str(input_path),
            result_dir,
            **common_options,
        )
    else:
        raise ValueError(
            "Unsupported input. Expected an APK/container "
            "(.apk, .xapk, .xpk, .apks, .apkm) or native .so file."
        )

    validate_analysis_structure(result)

    print_analysis_summary(
        input_path,
        result,
        result_path,
    )


def command_inventory(args):
    from .inventory import load_inventory

    result = {}

    if args.kind in ("sources", "all"):
        result["sources"] = load_inventory("sources")

    if args.kind in ("sinks", "all"):
        result["sinks"] = load_inventory("sinks")

    print(json.dumps(result, indent=2, ensure_ascii=False))


def command_classify(args):
    from .ml import (
        load_checkpoint,
        predict_analysis,
    )

    analysis = load_analysis_json(args.analysis_json)

    model, encoder, checkpoint = load_checkpoint(
        args.model,
        device=args.device,
    )

    threshold = args.threshold

    if threshold is None:
        threshold = (
            checkpoint.get("detection", {}) or {}
        ).get("threshold", 0.5)

    prediction = predict_analysis(
        model,
        analysis,
        encoder,
        threshold=threshold,
        device=args.device,
    )

    print(
        json.dumps(
            prediction,
            indent=2,
            ensure_ascii=False,
        )
    )


def command_calibrate_evidence(args):
    from .evidence_calibration import fit_evidence_calibration

    input_path = Path(args.input)

    with input_path.open("r", encoding="utf-8") as stream:
        value = json.load(stream)

    if isinstance(value, list):
        records = value
    elif isinstance(value, dict):
        records = value.get(
            "candidate_paths",
            value.get("paths", []),
        )
    else:
        records = []

    if not isinstance(records, list):
        raise TypeError(
            "Calibration input must contain a list of path records."
        )

    calibration = fit_evidence_calibration(records)

    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(
            calibration,
            indent=2,
            ensure_ascii=False,
        ) + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            calibration,
            indent=2,
            ensure_ascii=False,
        )
    )


def command_sources_sinks(analysis):
    print(
        json.dumps(
            analysis["findings"],
            indent=2,
            ensure_ascii=False,
        )
    )


def command_paths(args, analysis):
    paths = analysis["candidate_paths"]

    # This limit applies only to terminal output.
    # It never changes analysis.json.
    if args.max_paths is not None:
        paths = paths[:max(0, args.max_paths)]

    if not (args.by_category or args.by_api):
        print(
            json.dumps(
                paths,
                indent=2,
                ensure_ascii=False,
            )
        )
        return

    grouped = {}
    source_api_counts = {}

    for path in paths:
        if not isinstance(path, dict):
            continue

        sink = path.get("sink", {})
        source = path.get("source", {})

        if not isinstance(sink, dict):
            sink = {}

        if not isinstance(source, dict):
            source = {}

        category = sink.get("category") or "uncategorized"
        api = (
            sink.get("api")
            or sink.get("symbol")
            or "unknown_api"
        )

        source_api = (
            source.get("api")
            or source.get("symbol")
            or "unknown_api"
        )

        source_api_counts[source_api] = (
            source_api_counts.get(source_api, 0) + 1
        )

        if args.by_category and args.by_api:
            grouped.setdefault(category, {}).setdefault(
                api, []
            ).append(path)
        elif args.by_category:
            grouped.setdefault(category, []).append(path)
        else:
            grouped.setdefault(api, []).append(path)

    if args.by_category and args.by_api:
        output = {
            "category_api_counts": {
                category: {
                    api: len(records)
                    for api, records in sorted(grouped[category].items())
                }
                for category in sorted(grouped)
            },
            "categories": grouped,
            "source_api_counts": dict(sorted(source_api_counts.items())),
        }

    elif args.by_category:
        output = {
            "category_counts": {
                category: len(records)
                for category, records in sorted(grouped.items())
            },
            "categories": grouped,
        }

    else:
        output = {
            "api_counts": {
                api: len(records)
                for api, records in sorted(grouped.items())
            },
            "apis": grouped,
            "source_api_counts": dict(sorted(source_api_counts.items())),
        }

    print(
        json.dumps(
            output,
            indent=2,
            ensure_ascii=False,
        )
    )


def command_export(args, analysis):
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)

    write_json(analysis, output)

    print(f"[+] Canonical analysis exported: {output}")


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "analyze":
        command_analyze(args)
        return

    if args.command == "inventory":
        command_inventory(args)
        return

    if args.command == "classify":
        command_classify(args)
        return

    if args.command == "calibrate-evidence":
        command_calibrate_evidence(args)
        return

    analysis = load_analysis_json(args.analysis_json)

    if args.command == "sources-sinks":
        command_sources_sinks(analysis)
        return

    if args.command == "paths":
        command_paths(args, analysis)
        return

    if args.command == "export":
        command_export(args, analysis)
        return


if __name__ == "__main__":
    main()
