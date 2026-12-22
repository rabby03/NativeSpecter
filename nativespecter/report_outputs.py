"""Additional reproducible and training-friendly report artifacts."""

import json
import platform
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from .evidence import classify_sink_boundary, label_template, sink_semantics
from .exporters import compact_candidate_path, strip_removed_flow_report_fields
from .graph import (build_candidate_graph, build_source_sink_graph,
                    function_location)
from .cache_utils import sha256_file


def _write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)


def _copy_if_present(source, target):
    source = Path(source)
    if source.exists() and source.is_file():
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)


_FAST_OUTPUT_FILES = {
    Path("modular/analysis/analysis.json"),
    Path("modular/findings/source_sink.json"),
    Path("modular/training/labels.json"),
}


def prune_fast_output(output_dir):
    """Remove generated fast-scan artifacts that are not model inputs."""
    output_dir = Path(output_dir)
    if not output_dir.exists():
        return
    for path in sorted(output_dir.rglob("*"), key=lambda item: len(item.parts), reverse=True):
        relative = path.relative_to(output_dir)
        if path.is_file() or path.is_symlink():
            if relative not in _FAST_OUTPUT_FILES:
                path.unlink(missing_ok=True)
        elif path.is_dir():
            try:
                path.rmdir()
            except OSError:
                pass


_GRAPH_INSTRUCTION_KEYS = {"instruction", "instructions", "instruction_addresses"}


def _strip_graph_instructions(value):
    """Remove instruction payloads from the consumer-facing modular graph."""
    if isinstance(value, dict):
        return {
            key: _strip_graph_instructions(child)
            for key, child in value.items()
            if key not in _GRAPH_INSTRUCTION_KEYS
        }
    if isinstance(value, list):
        return [_strip_graph_instructions(item) for item in value]
    return value


def _group_findings_by_api_and_symbol(findings):
    """Group findings as ``api -> symbol`` and merge duplicate records."""
    grouped = {}

    def values(value):
        return value if isinstance(value, list) else [value]

    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        api = finding.get("api") or "<unknown_api>"
        original_symbol = finding.get("symbol") or "<unknown_symbol>"
        symbol = original_symbol
        if isinstance(symbol, str) and ":" in symbol and symbol.split(":", 1)[0].lower().endswith(".so"):
            symbol = symbol.rsplit(":", 1)[-1]
        api_group = grouped.setdefault(str(api), {})
        item = api_group.get(str(symbol))
        if item is None:
            item = dict(finding)
            item.pop("api", None)
            item.pop("symbol", None)
            if symbol != original_symbol:
                item["native_symbols"] = [original_symbol]
            api_group[str(symbol)] = item
            continue
        for key, incoming in finding.items():
            if key in {"api", "symbol"}:
                continue
            if key == "native_symbols":
                continue
            if key == "description" and key in item and item[key] != incoming:
                descriptions = []
                for description in list(values(item[key])) + list(values(incoming)):
                    if isinstance(description, str) and " | " in description:
                        descriptions.extend(description.split(" | "))
                    else:
                        descriptions.append(description)
                unique = []
                for description in descriptions:
                    if description not in unique:
                        unique.append(description)
                item[key] = " | ".join(str(description) for description in unique)
                continue
            if key not in item or item[key] == incoming:
                item.setdefault(key, incoming)
                continue
            combined = list(values(item[key]))
            for candidate in values(incoming):
                if not any(candidate == existing for existing in combined):
                    combined.append(candidate)
            item[key] = combined
        if symbol != original_symbol:
            native_symbols = item.setdefault("native_symbols", [])
            if original_symbol not in native_symbols:
                native_symbols.append(original_symbol)
    return grouped


def _compact_grouped_findings(grouped):
    """Factor repeated finding metadata into deterministic, readable profiles."""
    variable_fields = {"category", "description", "taint_parameter", "native_symbols"}
    all_findings = [finding for symbols in grouped.values() for finding in symbols.values()]
    defaults = {}
    aliases = {}

    if all_findings:
        for alias, canonical in (("api_domain", "api_type"), ("library", "api_library")):
            if all(alias in finding and canonical in finding and
                   finding[alias] == finding[canonical] for finding in all_findings):
                aliases[alias] = canonical

        for key in sorted(set.intersection(*(set(finding) for finding in all_findings))):
            values = {json.dumps(finding[key], sort_keys=True, ensure_ascii=False)
                      for finding in all_findings}
            if len(values) == 1 and key not in variable_fields and key not in aliases:
                defaults[key] = all_findings[0][key]

    profile_keys = {}
    profile_values = {}

    for symbols in grouped.values():
        for finding in symbols.values():
            profile = {
                key: value for key, value in finding.items()
                if key not in variable_fields and key not in defaults and key not in aliases
            }
            profile_key = json.dumps(profile, sort_keys=True, ensure_ascii=False)
            profile_keys.setdefault(profile_key, profile)

    profile_ids = {}
    for index, profile_key in enumerate(sorted(profile_keys), start=1):
        profile_id = f"p{index:03d}"
        profile_ids[profile_key] = profile_id
        profile_values[profile_id] = profile_keys[profile_key]

    compact = {}
    for api, symbols in grouped.items():
        compact[api] = {}
        for symbol, finding in symbols.items():
            profile = {
                key: value for key, value in finding.items()
                if key not in variable_fields and key not in defaults and key not in aliases
            }
            profile_key = json.dumps(profile, sort_keys=True, ensure_ascii=False)
            profile_id = profile_ids[profile_key]
            compact[api][symbol] = {
                "profile": profile_id,
                **{
                    key: value for key, value in finding.items()
                    if key in variable_fields
                },
            }
    return defaults, aliases, profile_values, compact


def _input_hash(input_path):
    path = Path(input_path)
    if not path.is_file():
        return None
    return sha256_file(path)


def _caller_callee_views(result):
    """Return minimal compatibility views without changing legacy reports."""
    function_index = {}
    for function in result.get("functions", []):
        item = {"name": function} if isinstance(function, str) else function
        location = function_location(item, fallback_file=result.get("input"))
        if location["function"]:
            function_index[location["function"]] = location
    for node in result.get("unified_graph", {}).get("nodes", []):
        location = function_location(node, fallback_file=result.get("input"))
        if location["function"]:
            function_index.setdefault(location["function"], location)

    def endpoint(name):
        location = dict(function_index.get(name) or {
            "function": name, "file": result.get("input"), "container": None
        })
        location.setdefault("function", name)
        return location

    def edge_record(caller, callee):
        caller_info = endpoint(caller)
        callee_info = endpoint(callee)
        # Keep caller/callee as strings for existing consumers and add
        # explicit location fields for graph/source-to-sink consumers.
        return {
            "caller": caller,
            "caller_function": caller_info["function"],
            "caller_file": caller_info.get("file"),
            "caller_source_file": caller_info.get("source_file"),
            "caller_class_path": caller_info.get("class_path"),
            "caller_container": caller_info.get("container"),
            "callee": callee,
            "callee_function": callee_info["function"],
            "callee_file": callee_info.get("file"),
            "callee_source_file": callee_info.get("source_file"),
            "callee_class_path": callee_info.get("class_path"),
            "callee_container": callee_info.get("container"),
        }

    edge_pairs = sorted({
        (edge.get("caller", edge.get("from")), edge.get("callee", edge.get("to")))
        for edge in result.get("edges", [])
        if edge.get("caller", edge.get("from")) and edge.get("callee", edge.get("to"))
    })
    graph_view = {"edges": [edge_record(caller, callee)
                            for caller, callee in edge_pairs]}
    path_view = []
    seen = set()
    for path in result.get("candidate_paths", []):
        nodes = path.get("nodes", [])
        source = path.get("source", {}).get("symbol") or (nodes[0] if nodes else None)
        sink = path.get("sink", {}).get("symbol") or (nodes[-1] if nodes else None)
        if not source or not sink:
            continue
        route = tuple((nodes[index], nodes[index + 1]) for index in range(len(nodes) - 1))
        key = (source, sink, route)
        if key in seen:
            continue
        seen.add(key)
        path_view.append({
            "source": source,
            "source_function": endpoint(source)["function"],
            "source_file": endpoint(source).get("file"),
            "source_code_file": endpoint(source).get("source_file"),
            "source_class_path": endpoint(source).get("class_path"),
            "source_container": endpoint(source).get("container"),
            "sink": sink,
            "sink_function": endpoint(sink)["function"],
            "sink_file": endpoint(sink).get("file"),
            "sink_code_file": endpoint(sink).get("source_file"),
            "sink_class_path": endpoint(sink).get("class_path"),
            "sink_container": endpoint(sink).get("container"),
            "edges": [edge_record(caller, callee) for caller, callee in route],
        })
    path_view.sort(key=lambda item: (item["source"], item["sink"], item["edges"]))
    return graph_view, {"paths": path_view}


def _boundary_record(finding, manifest):
    """Summarize a sink without treating component capability as proof."""
    feasible, channel = classify_sink_boundary(finding)
    semantic = sink_semantics(finding) or {}
    if semantic.get("role") in {"external_component_delivery", "external_delivery"}:
        exported = finding.get("target_exported")
        if exported is None:
            target = finding.get("target_component") or finding.get("target_class")
            exported = any(
                component.get("name") == target
                and component.get("exported") is True
                for component in (manifest or {}).get("components", [])
                if isinstance(component, dict)
            )
        feasible = True if exported is True else "unknown"
    elif channel == "exported_broadcast_or_component":
        exported = finding.get("target_exported")
        if exported is None:
            target = finding.get("target_component") or finding.get("target_class")
            exported = any(
                component.get("name") == target
                and component.get("exported") is True
                for component in (manifest or {}).get("components", [])
                if isinstance(component, dict)
            )
        feasible = True if exported is True else "unknown"
    leaves_device = channel in {
        "network_output", "telephony_or_messaging", "bluetooth_nfc_usb",
    } and feasible is True
    state = (
        "confirmed_target" if feasible is True and semantic.get("role") in {"external_component_delivery", "external_delivery"}
        else "confirmed_operation" if feasible is True
        else "capability_only" if feasible == "unknown"
        else "not_external"
    )
    return {
        "api": finding.get("api"), "symbol": finding.get("symbol"),
        "category": finding.get("category"), "boundary": finding.get("boundary"),
        "data_leaves_app": feasible, "data_leaves_device": leaves_device,
        "channel": channel,
        "sink_semantics": semantic, "boundary_state": state,
    }


def write_extended_outputs(result, output_dir, native_reports=None, compact=False):
    """Write derived artifacts, with an intentionally small default view."""
    output_dir = Path(output_dir)
    modular_dir = output_dir / "modular"
    analysis_dir = modular_dir / "analysis"
    core_dir = modular_dir / "core"
    findings_dir = modular_dir / "findings"
    graphs_dir = modular_dir / "graphs"
    java_dir = modular_dir / "java"
    training_dir = modular_dir / "training"
    native_reports = native_reports or []
    findings = result.get("findings", [])
    paths = result.get("candidate_paths", [])
    manifest = result.get("manifest", {"permissions": [], "components": []})

    if compact:
        # analysis.json, source_sink.json, and labels.json were written by the
        # APK analyzer immediately before this function. Everything else is
        # redundant for graph classification, path scoring, and explanation.
        prune_fast_output(output_dir)
        return

    def write_findings_outputs():
        defaults, aliases, profiles, grouped_findings = _compact_grouped_findings(
            _group_findings_by_api_and_symbol(findings)
        )
        _write_json(findings_dir / "findings.json", {
            "schema_version": "0.2",
            "defaults": defaults,
            "field_aliases": aliases,
            "profiles": profiles,
            "findings": grouped_findings,
        })
        boundary_records = []
        boundary_counts = {}
        for finding in findings:
            if finding.get("kind") != "sink":
                continue
            record = _boundary_record(finding, manifest)
            boundary_records.append(record)
            channel = record["channel"]
            boundary_counts[channel] = boundary_counts.get(channel, 0) + 1
        _write_json(findings_dir / "external_boundaries.json", {
            "schema_version": "0.1", "sink_count": len(boundary_records),
            "channel_counts": boundary_counts, "sinks": boundary_records,
        })

    if not compact:
        _write_json(graphs_dir / "candidate_graph.json",
                    result.get("candidate_graph") or build_candidate_graph(paths))
        _write_json(findings_dir / "source_sink_graph.json",
                    result.get("source_sink_graph") or build_source_sink_graph(paths))
        # Additive views for consumers that only accept caller/callee
        # relationships. Source/sink views are kept under modular/findings.
        graph_view, source_sink_view = _caller_callee_views(result)
        _write_json(graphs_dir / "graph_caller_callee.json", graph_view)
        _write_json(findings_dir / "source_sink_caller_callee.json", source_sink_view)

    write_findings_outputs()

    boundary_records = []
    boundary_counts = {}
    for finding in findings:
        if finding.get("kind") != "sink":
            continue
        record = _boundary_record(finding, manifest)
        boundary_records.append(record)
        channel = record["channel"]
        boundary_counts[channel] = boundary_counts.get(channel, 0) + 1
    _write_json(java_dir / "manifest.json", manifest)
    if not compact:
        _write_json(java_dir / "jni_bridges.json", result.get("jni", {
            "bridges": [], "unresolved": [], "statistics": {"resolved": 0, "unresolved": 0}
        }))
    advanced = result.get("advanced_static", {})
    if not compact:
        _write_json(analysis_dir / "lifecycle.json",
                    result.get("static_features", {}).get("lifecycle", {}))
        _write_json(analysis_dir / "icc.json",
                    result.get("static_features", {}).get("icc", {}))
        _write_json(analysis_dir / "ir.json", advanced.get("ir", {}))
        _write_json(analysis_dir / "points_to.json", advanced.get("points_to", {}))
        _write_json(analysis_dir / "reflection_resolution.json", advanced.get("reflection_resolution", {}))
        _write_json(analysis_dir / "dynamic_loading_resolution.json",
                    advanced.get("dynamic_loading_resolution", {}))
        _write_json(analysis_dir / "native_operations.json", advanced.get("native_operations", {}))
        _write_json(analysis_dir / "android_context.json", advanced.get("android_context", {}))
        _write_json(analysis_dir / "android_framework.json", advanced.get("android_framework", {}))
        _write_json(analysis_dir / "registered_jni.json", advanced.get("registered_jni", {}))
        _write_json(analysis_dir / "jni_state_bindings.json", advanced.get("jni_state_bindings", {}))
        _write_json(analysis_dir / "jni_value_transfers.json", advanced.get("jni_value_transfers", {}))
        _write_json(analysis_dir / "native_side_effects.json", advanced.get("native_side_effects", {}))
        (analysis_dir / "indirect_calls.json").unlink(missing_ok=True)
        (analysis_dir / "dispatch_targets.json").unlink(missing_ok=True)
        _write_json(analysis_dir / "cross_language_flow.json", advanced.get("cross_language_flow", {}))
        _write_json(analysis_dir / "buffer_string_flow.json", advanced.get("buffer_string_flow", {}))
        _write_json(analysis_dir / "constant_propagation.json", advanced.get("constant_propagation", {}))
        # Byte-flow evidence is no longer part of the public report surface.
        (analysis_dir / "byte_flow.json").unlink(missing_ok=True)
    # Remove the obsolete runtime sidecar when reusing an older output
    # directory.  Current analyses are static-only and never recreate it.
    (analysis_dir / "runtime_validation.json").unlink(missing_ok=True)

    statistics = result.get("statistics", {})
    static_features = result.get("static_features", {})
    _write_json(training_dir / "features.json", {
        "schema_version": "0.1",
        "counts": statistics,
        "static_flow": result.get("static_flow", {}),
        "boundary_channels": boundary_counts,
        "reflection_use_count": len(static_features.get("reflection", {}).get("uses", [])),
        "dynamic_loading_count": len(static_features.get("dynamic_loading", {}).get("uses", [])),
    })
    errors = []
    if result.get("ghidra_error"):
        errors.append({"scope": "native", "error": result["ghidra_error"]})
    for report in native_reports:
        if report.get("ghidra_error"):
            errors.append({"scope": report.get("input"), "error": report["ghidra_error"]})
    _write_json(core_dir / "errors.json", {"schema_version": "0.1", "errors": errors})
    _write_json(core_dir / "summary.json", {
        "schema_version": "0.1", "input": result.get("input"),
        "statistics": statistics, "candidate_path_count": len(paths),
        "external_boundary_count": sum(1 for x in boundary_records if x["data_leaves_app"] is True),
        "device_egress_count": sum(1 for x in boundary_records if x["data_leaves_device"] is True),
        "error_count": len(errors), "backend": result.get("backend"),
    })
    _write_json(core_dir / "provenance.json", {
        "schema_version": "0.1", "created_utc": datetime.now(timezone.utc).isoformat(),
        "input": result.get("input"), "input_sha256": _input_hash(result.get("input", "")),
        "python": sys.version, "platform": platform.platform(),
        "backend": result.get("backend"), "analysis_schema": result.get("schema_version"),
    })

    if not compact:
        # Keep the modular graph structural: instruction streams belong in the
        # detailed analysis artifacts, not in the caller/callee graph view.
        _write_json(graphs_dir / "graph.json",
                    _strip_graph_instructions({
                        "functions": result.get("functions", []),
                        "edges": result.get("edges", []),
                        "unified_graph": result.get("unified_graph", {}),
                    }))

    # Decompose the complete analysis into independently consumable artifacts.
    # This is additive; analysis.json remains the canonical combined report.
    path_output = ([compact_candidate_path(path) for path in paths]
                   if compact else [strip_removed_flow_report_fields(path) for path in paths])
    _write_json(analysis_dir / "paths.json", {
        "count": len(paths), "paths": path_output,
    })
    if not compact:
        _write_json(analysis_dir / "functions.json", {
            "count": len(result.get("functions", [])),
            "functions": result.get("functions", []),
        })
        _write_json(analysis_dir / "edges.json", {
            "count": len(result.get("edges", [])),
            "edges": result.get("edges", []),
        })
        _write_json(analysis_dir / "jni.json", result.get("jni", {
            "bridges": [], "unresolved": [],
        }))
        _write_json(analysis_dir / "registered_jni.json", advanced.get("registered_jni", {}))
        _write_json(analysis_dir / "ir.json", advanced.get("ir", {}))
        _write_json(analysis_dir / "points_to.json", advanced.get("points_to", {}))
        _write_json(analysis_dir / "reflection_resolution.json", advanced.get("reflection_resolution", {}))
        _write_json(analysis_dir / "dynamic_loading_resolution.json",
                    advanced.get("dynamic_loading_resolution", {}))
        _write_json(analysis_dir / "native_operations.json", advanced.get("native_operations", {}))
        _write_json(analysis_dir / "android_context.json", advanced.get("android_context", {}))
        _write_json(analysis_dir / "flow.json", {
            "static_flow": result.get("static_flow", {}),
            "path_flow": [{"nodes": path.get("nodes", []),
                           "data_flow": path.get("data_flow", {}),
                           "alias_analysis": path.get("alias_analysis", {})}
                          for path in paths],
        })
    labels_path = training_dir / "labels.json"
    if labels_path.exists():
        _copy_if_present(labels_path, analysis_dir / "labels.json")
    else:
        _write_json(analysis_dir / "labels.json", label_template(
            paths, result.get("sample_label"), result.get("sample_class"),
            result.get("sample_family"),
        ))
    files = ["paths.json", "labels.json"]
    if not compact:
        files = ["functions.json", "edges.json", "paths.json", "jni.json",
                 "registered_jni.json", "lifecycle.json", "icc.json",
                 "ir.json", "points_to.json",
                 "reflection_resolution.json", "dynamic_loading_resolution.json",
                 "native_operations.json", "android_context.json", "flow.json",
                 "labels.json"]
    _write_json(analysis_dir / "index.json", {
        "description": "Decomposed view of analysis.json",
        "files": files,
    })
    for report in native_reports:
        source_dir = Path(report.get("input", "")).parent
        library_name = Path(report.get("input", "native")).name
        # Keep only backend evidence per library. All derived analysis is
        # emitted once from the unified APK result above.
        for name in (("elf.json",) if compact else ("elf.json", "ghidra_graph.json")):
            source = source_dir / name
            target = output_dir / "modular" / "native" / library_name / name
            if source.resolve() != target.resolve():
                _copy_if_present(source, target)
        if compact:
            (source_dir / "ghidra_graph.json").unlink(missing_ok=True)
            (output_dir / "modular" / "native" / library_name / "ghidra_graph.json").unlink(missing_ok=True)
