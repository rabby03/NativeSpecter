#!/usr/bin/env python3
"""Remove phantom JNI bridges from already-processed ``training.json`` files.

Background: ``resolve_jni_bridges`` used to emit one unresolved
``<unresolved-native>:Java_...`` bridge per Java method.  All overloads of a
method share one synthetic export name, so these phantom nodes became hubs
joining overloads and fabricating source-to-sink shortcuts in the persisted
compact training views.

Curation strategy (no APK re-analysis):

1. Drop every ``<unresolved-native>:...`` node and its incident edges from
   ``behavior_subgraph`` (the compact form retains all real call/JNI edges
   among path-relevant nodes).
2. Keep every candidate/detection path that does not touch a phantom node
   verbatim (its edges are all real).
3. For each dropped source/sink pair, try to re-route with BFS over the
   cleaned behavior graph.  The original candidate search graph was
   undirected (see ``analyzer._build_candidate_search_graph``), so adjacency
   here is undirected too, with sorted neighbours for determinism.  Recovery
   is bounded by the longest clean path in the same file.
4. Pairs that cannot be re-routed are dropped: their real route needed a
   node that compaction had pruned because no (clean) path used it.  Those
   pairs are only recoverable by re-analyzing the APK.
5. Rebuild ``candidate_graph`` / ``source_sink_graph`` from the curated
   paths and re-encode everything with the pipeline's own
   ``compact_training_analysis`` so the output format is identical.

Recovered detection paths reuse the dropped path's record (source, sink,
data_flow, boundary evidence, path_label): those fields are derived from the
source/sink endpoints, which are unchanged.  Candidate-only paths stay
identity-only records (``path_id`` + ``nodes``), exactly as compaction
produces them when detection paths exist.

Default is a dry run that only reports counts.  Pass ``--apply`` to rewrite
files; originals are copied to ``--backup-dir`` first.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections import defaultdict, deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nativespecter.analyzer import _build_source_sink_view  # noqa: E402
from nativespecter.graph import build_candidate_graph  # noqa: E402
from nativespecter.training_view import compact_training_analysis  # noqa: E402

PHANTOM = "<unresolved-native>:"
# Behavior-graph nodes that are not call-graph endpoints.  Edges touching
# them (apk containment, permissions, components, transformation/user-api
# helper nodes) must not become BFS shortcuts.
NON_CALL_ENTITY_TYPES = {
    "apk", "permission", "component", "transformation",
    "api", "android_api", "url_domain", "ip_address", "source", "sink",
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Strip phantom <unresolved-native> JNI hubs from training.json files."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("models/real/analyses"),
        help="Directory searched recursively for training.json files",
    )
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        help="Specific training.json files (default: all under --root)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Rewrite files in place after backing up (default: dry run)",
    )
    parser.add_argument(
        "--backup-dir",
        type=Path,
        default=None,
        help="Where originals are copied before rewriting "
             "(default: <root>/.pre-jni-curation-backup)",
    )
    return parser.parse_args()


def node_identity(node):
    if isinstance(node, dict):
        return node.get("id") or node.get("name") or node.get("function") or node.get("symbol")
    return node


def is_phantom(identity):
    return isinstance(identity, str) and identity.startswith(PHANTOM)


def decode_edge(edge, identities):
    """Return (source, target, direction) identities for a compact edge."""
    if isinstance(edge, (list, tuple)):
        if len(edge) < 2:
            return None
        source, target = edge[0], edge[1]
        direction = edge[3] if len(edge) > 3 else None
        if isinstance(source, int) and 0 <= source < len(identities):
            source = identities[source]
        if isinstance(target, int) and 0 <= target < len(identities):
            target = identities[target]
        return source, target, direction
    if isinstance(edge, dict):
        source = (
            edge.get("caller") or edge.get("from") or edge.get("source")
            or edge.get("source_id")
        )
        target = (
            edge.get("callee") or edge.get("to") or edge.get("target")
            or edge.get("target_id")
        )
        if isinstance(source, int) and 0 <= source < len(identities):
            source = identities[source]
        if isinstance(target, int) and 0 <= target < len(identities):
            target = identities[target]
        return source, target, edge.get("direction")
    return None


def decode_path_nodes(path, identities):
    nodes = []
    for node in path.get("nodes") or []:
        if isinstance(node, int) and 0 <= node < len(identities):
            nodes.append(identities[node])
        else:
            nodes.append(node)
    return nodes


def pair_key(path, nodes):
    source = path.get("source") if isinstance(path.get("source"), dict) else {}
    sink = path.get("sink") if isinstance(path.get("sink"), dict) else {}
    source_key = source.get("symbol") or (nodes[0] if nodes else None)
    sink_key = sink.get("symbol") or (nodes[-1] if nodes else None)
    return (str(source_key), str(sink_key))


def bfs_routes(adjacency, source, targets, cutoff):
    """Shortest undirected routes from source to each target (sorted BFS)."""
    targets = set(targets)
    predecessor = {source: None}
    distance = {source: 0}
    queue = deque([source])
    found = set()
    while queue:
        node = queue.popleft()
        if node in targets:
            found.add(node)
            if found == targets:
                break
        if distance[node] >= cutoff:
            continue
        for neighbour in adjacency.get(node, ()):
            if neighbour not in predecessor:
                predecessor[neighbour] = node
                distance[neighbour] = distance[node] + 1
                queue.append(neighbour)
    routes = {}
    for sink in found:
        route = []
        node = sink
        seen = set()
        while node is not None and node not in seen:
            seen.add(node)
            route.append(node)
            node = predecessor.get(node)
        if node is None:
            route.reverse()
            if route and route[0] == source and route[-1] == sink:
                routes[sink] = route
    return routes


def curate(analysis):
    """Return (curated_compact_analysis, report) or (None, report) if clean."""
    behavior = analysis.get("behavior_subgraph") or {}
    nodes = behavior.get("nodes") or []
    identities = [node_identity(node) for node in nodes]
    if any(identity is None for identity in identities):
        raise ValueError("behavior_subgraph node without identity")

    phantom_indexes = {i for i, name in enumerate(identities) if is_phantom(name)}
    report = {
        "phantom_nodes": len(phantom_indexes),
        "paths_kept": 0,
        "phantom_paths": 0,
        "pairs_recovered": 0,
        "pairs_lost": 0,
    }
    if not phantom_indexes:
        return None, report

    # Cleaned adjacency + decoded edges for rebuilding the behavior graph.
    kept_nodes = []
    kept_index_by_identity = {}
    for i, node in enumerate(nodes):
        if i in phantom_indexes:
            continue
        kept_index_by_identity.setdefault(identities[i], len(kept_nodes))
        kept_nodes.append(node)

    entity_by_identity = {}
    for node in kept_nodes:
        entity_by_identity.setdefault(
            node_identity(node),
            node.get("entity_type") if isinstance(node, dict) else None,
        )

    adjacency = defaultdict(set)
    decoded_edges = []
    for edge in behavior.get("edges") or []:
        decoded = decode_edge(edge, identities)
        if decoded is None:
            continue
        source, target, direction = decoded
        if is_phantom(source) or is_phantom(target):
            continue
        if source not in kept_index_by_identity or target not in kept_index_by_identity:
            continue
        if (
            entity_by_identity.get(source) in NON_CALL_ENTITY_TYPES
            or entity_by_identity.get(target) in NON_CALL_ENTITY_TYPES
        ):
            continue
        record = {"source": source, "target": target}
        if direction:
            record["direction"] = direction
        decoded_edges.append(record)
        adjacency[source].add(target)
        adjacency[target].add(source)
    adjacency = {name: tuple(sorted(values)) for name, values in adjacency.items()}

    # Split paths into clean (kept verbatim) and phantom (drop or re-route).
    def collect(key):
        clean, phantom = [], []
        for path in analysis.get(key) or []:
            if not isinstance(path, dict):
                continue
            route = decode_path_nodes(path, identities)
            if not route or any(name is None for name in route):
                continue
            item = dict(path)
            item["nodes"] = route
            if any(is_phantom(name) for name in route):
                phantom.append(item)
            else:
                clean.append(item)
        return clean, phantom

    detection_clean, detection_phantom = collect("detection_paths")
    candidate_clean, candidate_phantom = collect("candidate_paths")

    clean_pairs = {
        pair_key(path, path["nodes"])
        for path in detection_clean + candidate_clean
    }
    detection_pairs = {pair_key(p, p["nodes"]) for p in detection_clean}
    report["paths_kept"] = len(detection_clean) + len(candidate_clean)
    report["phantom_paths"] = len(detection_phantom) + len(candidate_phantom)

    # Templates for recovery, preferring full detection records.
    templates = {}
    for path in detection_phantom:
        templates.setdefault(pair_key(path, path["nodes"]), path)
    for path in candidate_phantom:
        templates.setdefault(pair_key(path, path["nodes"]), path)
    for path in detection_clean + candidate_clean:
        templates.setdefault(pair_key(path, path["nodes"]), path)

    dropped_pairs = [key for key in templates if key not in clean_pairs]
    # Only pairs that actually lost a path to a phantom need recovery.
    phantom_pairs = {
        pair_key(p, p["nodes"]) for p in detection_phantom + candidate_phantom
    }
    dropped_pairs = [key for key in dropped_pairs if key in phantom_pairs]

    clean_lengths = [
        len(path["nodes"]) - 1
        for path in detection_clean + candidate_clean
    ]
    cutoff = max(clean_lengths) if clean_lengths else 0

    by_source = defaultdict(set)
    for source, sink in dropped_pairs:
        if source != sink:
            by_source[source].add(sink)

    recovered = {}  # pair -> route
    for source, targets in by_source.items():
        if source not in adjacency:
            continue
        for sink, route in bfs_routes(adjacency, source, targets, cutoff).items():
            recovered[(source, sink)] = route
    report["pairs_recovered"] = len(recovered)
    report["pairs_lost"] = len(dropped_pairs) - len(recovered)

    # Assemble the full curated path set (string nodes), one per pair.
    curated_by_pair = {}
    for path in detection_clean + candidate_clean:
        curated_by_pair.setdefault(pair_key(path, path["nodes"]), path)
    for key, route in recovered.items():
        template = templates[key]
        item = dict(template)
        item["nodes"] = route
        if not isinstance(item.get("source"), dict):
            item["source"] = {"symbol": key[0]}
        if not isinstance(item.get("sink"), dict):
            item["sink"] = {"symbol": key[1]}
        curated_by_pair[key] = item

    detection_pair_set = detection_pairs | {
        key for key in recovered
        if key in {pair_key(p, p["nodes"]) for p in detection_phantom}
    }

    ordered = sorted(
        curated_by_pair.values(), key=lambda p: tuple(p["nodes"])
    )
    all_paths = []
    detection_paths = []
    for index, path in enumerate(ordered):
        item = dict(path)
        item["path_id"] = f"path_{index:06d}"
        all_paths.append(item)
        if pair_key(item, item["nodes"]) in detection_pair_set:
            detection_paths.append(item)

    findings = [
        finding for finding in (analysis.get("findings") or [])
        if not (
            isinstance(finding, dict)
            and is_phantom(finding.get("symbol"))
        )
    ]

    candidate_graph = build_candidate_graph(all_paths)
    pseudo = {
        "schema_version": analysis.get("schema_version"),
        "sample_label": analysis.get("sample_label"),
        "permissions": analysis.get("permissions") or [],
        "components": analysis.get("components") or [],
        "findings": findings,
        "behavior_subgraph": {"nodes": kept_nodes, "edges": decoded_edges},
        "candidate_graph": candidate_graph,
        "source_sink_graph": _build_source_sink_view(all_paths, candidate_graph),
        "candidate_paths": all_paths,
        "detection_paths": detection_paths,
    }
    compact = compact_training_analysis(pseudo)
    validate(compact)
    return compact, report


def validate(compact):
    """Assert no phantom survived and every path step is a graph edge."""
    if PHANTOM in json.dumps(compact, ensure_ascii=False):
        raise ValueError("phantom node survived curation")
    behavior = compact.get("behavior_subgraph") or {}
    nodes = behavior.get("nodes") or []
    identities = [node_identity(node) for node in nodes]
    edges = set()
    for edge in behavior.get("edges") or []:
        decoded = decode_edge(edge, identities)
        if decoded:
            source, target, _ = decoded
            edges.add((source, target))
            edges.add((target, source))
    known = set(identities)
    for key in ("candidate_paths", "detection_paths"):
        for path in compact.get(key) or []:
            route = decode_path_nodes(path, identities)
            if any(name is None for name in route):
                raise ValueError(f"{key} path node index out of range")
            for caller, callee in zip(route, route[1:]):
                # Some native path nodes were pruned from behavior_subgraph
                # by marker-based selection, so their paths stay
                # string-encoded and their steps cannot be checked against
                # the compact graph.  Only verify steps fully inside it.
                if caller not in known or callee not in known:
                    continue
                if (caller, callee) not in edges:
                    raise ValueError(
                        f"{key} path step not in behavior graph: "
                        f"{caller!r} -> {callee!r}"
                    )


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    if args.files:
        files = sorted(path.resolve() for path in args.files)
    else:
        if not root.is_dir():
            raise SystemExit(f"Dataset directory does not exist: {root}")
        files = sorted(root.rglob("training.json"))
    backup_dir = (
        args.backup_dir.resolve()
        if args.backup_dir
        else root / ".pre-jni-curation-backup"
    )

    totals = defaultdict(int)
    failures = 0
    for index, path in enumerate(files, 1):
        try:
            analysis = json.loads(path.read_text(encoding="utf-8"))
            compact, report = curate(analysis)
        except Exception as exc:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"[{index}/{len(files)}] FAILED {path}: {exc}")
            continue

        if compact is None:
            totals["clean_files"] += 1
            print(f"[{index}/{len(files)}] clean (skipped) {path}")
            continue

        for key, value in report.items():
            totals[key] += value
        totals["curated_files"] += 1
        print(
            f"[{index}/{len(files)}] phantom_nodes={report['phantom_nodes']} "
            f"kept={report['paths_kept']} phantom_paths={report['phantom_paths']} "
            f"recovered={report['pairs_recovered']} lost={report['pairs_lost']} "
            f"{'APPLIED' if args.apply else 'dry-run'} {path}"
        )

        if args.apply:
            try:
                relative = path.relative_to(root)
            except ValueError:
                relative = Path(path.parent.name) / path.name
            backup = backup_dir / relative
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, backup)
            temporary = path.with_name(f".{path.name}.curate.tmp")
            temporary.write_text(
                json.dumps(
                    compact, separators=(",", ":"), ensure_ascii=False
                ) + "\n",
                encoding="utf-8",
            )
            temporary.replace(path)

    print(
        f"\nFiles: {len(files)} curated={totals['curated_files']} "
        f"clean={totals['clean_files']} failed={failures}"
    )
    print(
        f"Phantom nodes removed: {totals['phantom_nodes']} | "
        f"paths kept verbatim: {totals['paths_kept']} | "
        f"phantom paths dropped/re-routed: {totals['phantom_paths']} | "
        f"pairs recovered by BFS: {totals['pairs_recovered']} | "
        f"pairs lost: {totals['pairs_lost']}"
    )
    if args.apply:
        print(f"Backups: {backup_dir}")
    else:
        print("Dry run only; pass --apply to rewrite files.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
