
from __future__ import annotations

import os
import shutil
import subprocess
import time
import hashlib
import json
import threading
from collections import defaultdict
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .inventory import detect_findings
from .graph import (
    build_candidate_graph,
    build_unified_graph,
    build_behavior_subgraph,
    unique_source_sink_paths,
)
from .evidence import (
    classify_sink_data_flow,
    classify_source_data,
    enrich_paths,
)
from .apk import extract_native_libraries, prepare_apk_parts
from .exporters import write_json
from .dex import analyze_dex
from .static_analysis import (
    bridge_edges,
    resolve_jni_bridges,
    static_flow_summary,
)
from .cache_utils import sha256_file, shared_cache_dir
from .training_view import compact_training_analysis


# ---------------------------------------------------------------------------
# Capstone architecture
# ---------------------------------------------------------------------------

def _capstone_architecture(abi):
    from capstone import (
        CS_ARCH_ARM,
        CS_ARCH_ARM64,
        CS_ARCH_X86,
        CS_MODE_32,
        CS_MODE_64,
        CS_MODE_ARM,
    )

    abi = str(abi).lower()

    if "arm64-v8a" in abi:
        return CS_ARCH_ARM64, 0, "aarch64"

    if "armeabi" in abi:
        return CS_ARCH_ARM, CS_MODE_ARM, "arm"

    if "x86_64" in abi:
        return CS_ARCH_X86, CS_MODE_64, "x86_64"

    if "x86" in abi:
        return CS_ARCH_X86, CS_MODE_32, "x86"

    raise RuntimeError(f"Unsupported native ABI: {abi}")


# ---------------------------------------------------------------------------
# Capstone engines
# ---------------------------------------------------------------------------

def _capstone_make_engine(arch, mode):
    from capstone import Cs

    engine = Cs(arch, mode)
    engine.detail = True
    return engine


def _capstone_direct_target(insn):
    try:
        from capstone import CS_OP_IMM

        mnemonic = (insn.mnemonic or "").lower()

        if not (
            mnemonic.startswith("call")
            or mnemonic in {"bl", "blx", "jal", "jalr"}
            or mnemonic.startswith("bl.")
        ):
            return None

        for operand in insn.operands:
            if operand.type == CS_OP_IMM:
                return int(operand.imm)

    except Exception:
        return None

    return None


# ---------------------------------------------------------------------------
# Capstone native analysis
# ---------------------------------------------------------------------------

def analyze_capstone(binary_path, abi):
    """
    Disassemble native code using Capstone.

    Without ELF metadata, this implementation does not claim
    complete function recovery or complete call-graph recovery.
    """

    try:
        from capstone import CS_ARCH_ARM, CS_MODE_ARM
    except ImportError as exc:
        raise RuntimeError(
            "Capstone backend requires capstone. "
            "Install using: pip install capstone"
        ) from exc

    binary_path = Path(binary_path).resolve()

    arch, mode, architecture_name = _capstone_architecture(abi)

    data = binary_path.read_bytes()

    engine = _capstone_make_engine(arch, mode)

    # Raw binary disassembly is not equivalent to ELF function
    # disassembly. No reliable function boundaries are available here.
    instruction_count = 0

    for insn in engine.disasm(data, 0):
        instruction_count += 1

    return {
        "backend": "capstone_raw",
        "native_backend": (
            native_data.get("native_backend", "radare2")
            if native_data else "radare2"
        ),
        "functions": [],
        "edges": [],
        "statistics": {
            "instruction_count": instruction_count,
            "function_count": 0,
            "edge_count": 0,
            "architecture": architecture_name,
        },
    }, None


def _native_timeout():
    """Per-library radare2 budget in seconds (<=0 disables it).

    ``aaa`` on a large/malformed .so can run (or hang) indefinitely.  The
    native stage runs libraries in a ThreadPoolExecutor, and a worker
    thread blocked reading an r2pipe session cannot be cancelled, so one
    stuck library froze the whole pool -- indistinguishable from a
    deadlock.  Bounding the subprocess instead lets it be killed.

    The 1800s default is calibrated to real libraries: libkroll-v8.so
    (22MB) needs ~324s for ``aaa``, so a 300s budget pushed it into the
    ``aa`` fallback unnecessarily.  Libraries exceeding even 1800s still
    get the fallback rather than an empty result.
    """
    try:
        return float(os.environ.get("NATIVESPECTER_NATIVE_TIMEOUT", "1800"))
    except ValueError:
        return 1800.0


_AFLLJ_MARKER = "__NATIVESPECTER_AFLLJ__"
_AXLJ_MARKER = "__NATIVESPECTER_AXLJ__"


def _radare2_json_section(stdout, marker, end_marker=None):
    if marker not in stdout:
        return []
    section = stdout.split(marker, 1)[1]
    if end_marker is not None:
        section = section.split(end_marker, 1)[0]
    try:
        value = json.loads(section.strip())
    except ValueError:
        return []
    return value if isinstance(value, list) else []


def _native_fallback_timeout():
    """Budget for the ``aa`` fallback run (<=0 disables the fallback)."""
    try:
        return float(os.environ.get("NATIVESPECTER_NATIVE_FALLBACK_TIMEOUT", "180"))
    except ValueError:
        return 180.0


def _run_radare2(binary_path, analysis_cmd, timeout):
    """Run one batch radare2 command; kill the child if it overruns."""
    script = (
        f"e bin.relocs.apply=true; {analysis_cmd}; "
        f"echo {_AFLLJ_MARKER}; afllj; "
        f"echo {_AXLJ_MARKER}; axlj"
    )
    try:
        completed = subprocess.run(
            ["radare2", "-q0", "-2", "-c", script, str(binary_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "Radare2 backend requires the radare2 executable."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(
            f"radare2 {analysis_cmd} analysis of {binary_path.name} exceeded "
            f"{timeout:g}s (set NATIVESPECTER_NATIVE_TIMEOUT to raise it)"
        ) from exc

    stdout = completed.stdout or ""
    if completed.returncode != 0 and _AFLLJ_MARKER not in stdout:
        stderr = (completed.stderr or "").strip().splitlines()
        detail = stderr[-1] if stderr else f"exit code {completed.returncode}"
        raise RuntimeError(f"radare2 failed on {binary_path.name}: {detail}")
    return stdout


def analyze_radare2(binary_path, abi, timeout=None):
    """Recover native functions and call edges with Radare2.

    Runs radare2 as one batch subprocess (rather than an interactive
    r2pipe session) so a library whose ``aaa`` never finishes is killed
    at the timeout instead of wedging its pool worker forever.  On
    timeout, retry once with ``aa`` (symbol/entrypoint analysis only):
    ``aaa``'s pointer/call scanning is superlinear on huge stripped
    libraries (96MB libil2cpp: >300s, previously >1h), while ``aa``
    finishes in seconds with a partial graph -- better than the empty
    result a timeout otherwise produces.  The mode actually used is
    recorded in statistics as ``analysis_mode``.
    """
    binary_path = Path(binary_path).resolve()
    if timeout is None:
        timeout = _native_timeout()
    if timeout is not None and timeout <= 0:
        timeout = None

    analysis_mode = "aaa"
    try:
        stdout = _run_radare2(binary_path, "aaa", timeout)
    except TimeoutError:
        fallback_timeout = _native_fallback_timeout()
        if fallback_timeout <= 0:
            raise
        stdout = _run_radare2(binary_path, "aa", fallback_timeout)
        analysis_mode = "aa_fallback"

    raw_functions = _radare2_json_section(stdout, _AFLLJ_MARKER, _AXLJ_MARKER)
    raw_xrefs = _radare2_json_section(stdout, _AXLJ_MARKER)

    by_addr = {
        int(item["addr"]): item
        for item in raw_functions
        if isinstance(item, dict) and item.get("addr") is not None
    }
    functions = []
    for item in raw_functions:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        functions.append({
            "name": str(item["name"]),
            "address": item.get("addr"),
            "size": item.get("size", 0),
            "language": "native",
            "type": item.get("type", "fcn"),
            "is_external": str(item["name"]).startswith("sym.imp."),
            "container": binary_path.name,
        })

    function_ranges = sorted(
        (
            int(item["addr"]),
            int(item["addr"]) + int(item.get("size", 0) or 0),
            item,
        )
        for item in raw_functions
        if isinstance(item, dict) and item.get("addr") is not None
    )

    def function_at(address):
        if address is None:
            return None
        address = int(address)
        for start, end, item in function_ranges:
            if start <= address < end:
                return item
        return None

    edges = []
    seen = set()
    for xref in raw_xrefs:
        if not isinstance(xref, dict) or xref.get("type") != "CALL":
            continue
        caller = by_addr.get(xref.get("fcn_addr")) or function_at(xref.get("from"))
        callee = by_addr.get(xref.get("addr"))
        if caller is None or callee is None:
            continue
        key = (caller["name"], callee["name"])
        if key in seen:
            continue
        seen.add(key)
        edges.append({
            "caller": key[0], "callee": key[1],
            "kind": "call", "resolution": "radare2",
        })

    return {
        "backend": "radare2", "native_backend": "radare2",
        "functions": functions, "edges": edges,
        "statistics": {
            "instruction_count": sum(
                int(item.get("ninstrs", 0) or 0)
                for item in raw_functions if isinstance(item, dict)
            ),
            "function_count": len(functions),
            "edge_count": len(edges), "architecture": abi,
            "analysis_mode": analysis_mode,
        },
    }, None
# ---------------------------------------------------------------------------
# Function location annotation
# ---------------------------------------------------------------------------

def _annotate_function_locations(
    functions,
    file_path,
    container=None,
    language=None,
):
    file_path = (
        str(Path(file_path).resolve())
        if file_path
        else None
    )

    container = (
        container
        or (Path(file_path).name if file_path else None)
    )

    for function in functions or []:
        if isinstance(function, str):
            continue

        function.setdefault("file", file_path)
        function.setdefault("container", container)

        if language:
            function.setdefault("language", language)

    return functions


def _build_source_sink_view(paths, candidate_graph):
    """Build a source-grouped view from graph.py's flattened candidate paths."""
    trees = defaultdict(lambda: {
        "kind": "source_sink_tree",
        "source": None,
        "paths": [],
        "sink_leaves": [],
    })

    for index, path in enumerate(paths or []):
        if not isinstance(path, dict):
            continue
        nodes = [node for node in path.get("nodes", []) if node]
        if not nodes:
            continue

        source = nodes[0]
        tree = trees[source]
        tree["source"] = source
        sink_record = path.get("sink")
        sink = (
            sink_record.get("symbol") or sink_record.get("api")
            if isinstance(sink_record, dict)
            else None
        ) or nodes[-1]
        tree["paths"].append({
            "path_id": path.get("path_id", f"path_{index:06d}"),
            "nodes": nodes,
            "sink": sink,
        })
        if sink not in tree["sink_leaves"]:
            tree["sink_leaves"].append(sink)

    ordered = [trees[key] for key in sorted(trees)]
    return {
        "schema_version": "1.0",
        "kind": "source_sink_forest",
        "trees": ordered,
        "statistics": {
            "tree_count": len(ordered),
            "node_count": sum(
                len({node for item in tree["paths"] for node in item["nodes"]})
                for tree in ordered
            ),
            "edge_count": sum(
                max(0, len(item["nodes"]) - 1)
                for tree in ordered
                for item in tree["paths"]
            ),
            "candidate_node_count": candidate_graph.get("statistics", {}).get(
                "node_count", 0
            ),
            "candidate_edge_count": candidate_graph.get("statistics", {}).get(
                "edge_count", 0
            ),
        },
    }


class _CandidateSearchGraph:
    """Adjacency-only graph used exclusively for source/sink reachability."""

    __slots__ = ("nodes", "successors", "predecessors", "taint_allowed")

    def __init__(self):
        self.nodes = set()
        self.successors = defaultdict(set)
        self.predecessors = defaultdict(set)
        self.taint_allowed = {}

    def add_node(self, name):
        if name:
            name = str(name).strip()
            if name:
                self.nodes.add(name)

    def add_edge(self, caller, callee, taint_allowed=True):
        if not caller or not callee:
            return
        caller = str(caller).strip()
        callee = str(callee).strip()
        if not caller or not callee:
            return
        self.nodes.update((caller, callee))
        self.successors[caller].add(callee)
        self.predecessors[callee].add(caller)
        self.taint_allowed[(caller, callee)] = bool(taint_allowed)

    def __contains__(self, name):
        return str(name).strip() in self.nodes


def _edge_allows_taint(edge):
    """Return whether an edge may transfer a tainted value.

    Existing call graphs do not carry argument-level flow for every call, so
    an unspecified transfer is conservatively allowed. Explicit negative
    transfer evidence is the barrier used by taint mode.
    """

    if not isinstance(edge, dict):
        return False

    if edge.get("kind") == "jni_bridge":
        byte_flow = edge.get("byte_flow")
        if not isinstance(byte_flow, dict):
            return False
        if not byte_flow.get("signature_evidence"):
            return False
        if not (
            byte_flow.get("mapped_parameter_count", 0) > 0
            or byte_flow.get("return_transfer")
            or byte_flow.get("return_descriptor") not in {None, "V", ""}
        ):
            return False

    for key in ("taint_allowed", "taint_enabled", "value_transfer"):
        if key not in edge:
            continue
        value = edge[key]
        if isinstance(value, dict):
            if value.get("data_flow_supported") is False:
                return False
            if value.get("taint_reachable") is False:
                return False
            if value.get("taint_allowed") is False:
                return False
        elif value is False:
            return False

    if edge.get("taint_blocked") is True or edge.get("barrier") is True:
        return False

    return True


def _build_candidate_search_graph(functions, edges, taint_enabled=False):
    """Build a source/sink search view from caller-to-callee call edges.

    The canonical graph points from callers to callees.  A source and sink
    are commonly sibling callees of the same application method, so a direct
    source-to-sink search would miss that relationship.  Add reverse context
    edges only to this temporary search graph; the reported unified graph and
    original call edges remain unchanged.
    """
    # Candidate search needs only adjacency.  Do not copy every edge into a
    # second list and then retain a full attribute record for both directions.
    # The canonical edge records remain untouched and are used by the report.
    graph = _CandidateSearchGraph()

    for function in functions or []:
        if isinstance(function, str):
            graph.add_node(function)
        elif isinstance(function, dict):
            graph.add_node(
                function.get("name")
                or function.get("symbol")
                or function.get("api")
            )

    for edge in edges or []:
        if not isinstance(edge, dict):
            continue
        caller = edge.get("caller", edge.get("from"))
        callee = edge.get("callee", edge.get("to"))
        if not caller or not callee:
            continue
        taint_allowed = _edge_allows_taint(edge) if taint_enabled else True
        if not taint_allowed:
            continue
        graph.add_edge(caller, callee, taint_allowed=True)
        graph.add_edge(callee, caller, taint_allowed=True)

    return graph


def _scipy_reverse_shortest_routes(graph, sources, sinks, cutoff=None, allowed=None):
    """Return exact reverse-BFS routes using SciPy's compiled graph kernel.

    The search is processed in chunks of sinks, avoiding the large all-pairs
    distance matrix.  ``None`` means SciPy is unavailable or the graph could
    not be converted, allowing the pure-Python implementation to run.
    """
    try:
        import numpy as np
        from scipy.sparse import csr_matrix
        from scipy.sparse.csgraph import shortest_path
    except ImportError:
        return None

    # Restrict the matrix to the sink-reachable region when the caller has
    # already computed it; routes can only pass through those nodes.
    if allowed is not None:
        candidate_names = (allowed | set(sources) | set(sinks)) & graph.nodes
    else:
        candidate_names = graph.nodes
    names = sorted(candidate_names)
    if not names:
        return {}

    node_index = {name: index for index, name in enumerate(names)}
    indptr = [0]
    indices = []
    for name in names:
        indices.extend(
            node_index[neighbor]
            for neighbor in sorted(graph.successors.get(name, ()))
            if neighbor in node_index
        )
        indptr.append(len(indices))

    adjacency = csr_matrix(
        (
            np.ones(len(indices), dtype=np.int8),
            np.asarray(indices, dtype=np.int32),
            np.asarray(indptr, dtype=np.int64),
        ),
        shape=(len(names), len(names)),
    )
    reverse = adjacency.transpose().tocsr()
    source_indices = [node_index[name] for name in sources]
    routes = {}

    sink_pairs = [
        (sink, node_index[sink]) for sink in sinks if sink in node_index
    ]
    if not sink_pairs or not source_indices:
        return routes

    # One batched shortest_path call per chunk of sinks instead of one
    # call (with its validation overhead) per sink.  Chunking bounds the
    # distance/predecessor matrices to 64 x len(names).
    chunk_size = 64
    for chunk_start in range(0, len(sink_pairs), chunk_size):
        chunk = sink_pairs[chunk_start:chunk_start + chunk_size]
        distances, predecessors = shortest_path(
            reverse,
            directed=True,
            unweighted=True,
            indices=[sink_index for _, sink_index in chunk],
            return_predecessors=True,
        )

        for row, (sink, sink_index) in enumerate(chunk):
            distance_row = distances[row]
            predecessor_row = predecessors[row]

            for source, source_index in zip(sources, source_indices):
                if source == sink:
                    continue
                distance = distance_row[source_index]
                if not np.isfinite(distance):
                    continue
                if cutoff is not None and distance > int(cutoff):
                    continue

                # SciPy normally returns a predecessor tree, but native
                # graph inputs can be malformed enough to produce a
                # cyclic or otherwise unusable predecessor chain.  Do
                # not let route reconstruction turn that into an
                # unbounded graph-build loop.
                route = [source]
                current = source_index
                seen = {current}
                while current != sink_index and len(route) <= len(names):
                    current = int(predecessor_row[current])
                    if (
                        current < 0
                        or current >= len(names)
                        or current in seen
                    ):
                        route = []
                        break
                    seen.add(current)
                    route.append(names[current])
                if current != sink_index:
                    route = []
                if route:
                    routes[(source, sink)] = route

    return routes


def _unique_source_sink_paths(paths):
    """Keep one deterministic shortest route for each source/sink pair."""
    unique_routes = {}
    for path in sorted(
        unique_source_sink_paths(paths),
        key=lambda item: tuple(item.get("nodes", [])),
    ):
        if not isinstance(path, dict):
            continue
        nodes = tuple(path.get("nodes", []))
        if len(nodes) < 2:
            continue
        source = path.get("source", {}) or {}
        sink = path.get("sink", {}) or {}
        source_key = source.get("symbol") or nodes[0]
        sink_key = sink.get("symbol") or nodes[-1]
        key = (str(source_key), str(sink_key))
        current = unique_routes.get(key)
        if current is None:
            unique_routes[key] = path

    # Insertion order is already nodes-sorted: keys were first inserted
    # during the sorted iteration above, so values need no second sort.
    result = []
    for index, path in enumerate(unique_routes.values()):
        path["path_id"] = f"path_{index:06d}"
        result.append(path)
    return result


def _one_minimal_path_per_pair(
    graph, findings, cutoff=None, max_paths=None, taint_enabled=False,
):
    """Find one deterministic shortest route for each source/sink pair."""
    if max_paths is not None and max_paths <= 0:
        return []
    if cutoff is not None and int(cutoff) < 0:
        return []
    source_info = {}
    sink_info = {}
    # Cache the (expensive, regex-heavy) sink classification once per sink;
    # the results loop below previously recomputed it for every path.
    sink_flow_info = {}
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        symbol = finding.get("symbol")
        if not symbol or symbol not in graph:
            continue
        if finding.get("kind") == "source":
            if classify_source_data(finding)[0]:
                source_info.setdefault(symbol, finding)
        elif finding.get("kind") == "sink":
            if symbol in sink_info:
                continue
            flow = classify_sink_data_flow(finding)
            if flow[0]:
                sink_info[symbol] = finding
                sink_flow_info[symbol] = flow

    # Most of a large application graph is unrelated to the source/sink
    # findings.  Compute the sink-reachable region once, backwards, so every
    # source BFS can ignore dead regions.  The old implementation traversed
    # the complete graph independently for every source.
    sink_reachable = set()
    reverse_queue = deque(sorted(sink_info))
    sink_reachable.update(reverse_queue)
    while reverse_queue:
        node = reverse_queue.popleft()
        for predecessor in graph.predecessors.get(node, ()):
            if predecessor in sink_reachable:
                continue
            sink_reachable.add(predecessor)
            reverse_queue.append(predecessor)

    relevant_sources = {
        source for source in source_info
        if source in sink_reachable
    }
    sorted_sources = sorted(relevant_sources)
    sorted_sinks = sorted(sink_info)
    route_lookup = {}

    if len(sorted_sinks) < len(sorted_sources):
        # Exact reverse formulation: one BFS per sink instead of one BFS per
        # source.  The route is reconstructed in the original direction via
        # next_hop, so shortest-path semantics are unchanged.
        route_lookup = _scipy_reverse_shortest_routes(
            graph,
            sorted_sources,
            sorted_sinks,
            cutoff=cutoff,
            allowed=sink_reachable,
        )
        if route_lookup is not None:
            pass
        else:
            reverse_adjacency = {
                node: tuple(sorted(
                    predecessor
                    for predecessor in graph.predecessors.get(node, ())
                    if predecessor in sink_reachable
                ))
                for node in sink_reachable
            }
            for sink in sorted_sinks:
                if sink not in sink_reachable:
                    continue
                next_hop = {sink: None}
                distance = {sink: 0}
                queue = deque([sink])
                while queue:
                    node = queue.popleft()
                    if cutoff is not None and distance[node] >= int(cutoff):
                        continue
                    for predecessor in reverse_adjacency.get(node, ()):
                        if predecessor in next_hop:
                            continue
                        next_hop[predecessor] = node
                        distance[predecessor] = distance[node] + 1
                        queue.append(predecessor)
                for source in sorted_sources:
                    if source == sink or source not in next_hop:
                        continue
                    route = []
                    node = source
                    seen = set()
                    while node is not None and node not in seen:
                        seen.add(node)
                        route.append(node)
                        node = next_hop.get(node)
                    if node is None and route and route[-1] == sink:
                        route_lookup[(source, sink)] = route
    else:
        # Materialise sorted adjacency once, only for this per-source BFS
        # branch (the SciPy/reverse branches above do not use it).
        adjacency = {
            node: tuple(sorted(
                neighbor
                for neighbor in graph.successors.get(node, ())
                if neighbor in sink_reachable
            ))
            for node in sink_reachable
        }
        for source in sorted_sources:
            target_sinks = set(sink_info).difference({source})
            found_sinks = set()
            predecessor = {source: None}
            distance = {source: 0}
            queue = deque([source])
            while queue:
                node = queue.popleft()
                if node in target_sinks:
                    found_sinks.add(node)
                    if found_sinks == target_sinks:
                        break
                if cutoff is not None and distance[node] >= int(cutoff):
                    continue
                for neighbor in adjacency.get(node, ()):
                    if neighbor in predecessor:
                        continue
                    predecessor[neighbor] = node
                    distance[neighbor] = distance[node] + 1
                    queue.append(neighbor)
            for sink in sorted_sinks:
                if sink not in predecessor or sink == source:
                    continue
                route = []
                node = sink
                seen = set()
                while node is not None and node not in seen:
                    seen.add(node)
                    route.append(node)
                    node = predecessor.get(node)
                if node is None:
                    route.reverse()
                    route_lookup[(source, sink)] = route

    results = []
    for source in sorted_sources:
        for sink in sorted_sinks:
            route = route_lookup.get((source, sink))
            if not route:
                continue
            source_record = dict(source_info[source])
            sink_record = dict(sink_info[sink])
            source_record.setdefault("function", source)
            sink_record.setdefault("function", sink)
            source_domain = source_record.get("api_domain", source_record.get("api_type"))
            sink_domain = sink_record.get("api_domain", sink_record.get("api_type"))
            flow_supported, flow_confidence, flow_reason = sink_flow_info[sink]
            results.append({
                "nodes": route,
                "classification": "candidate_call_path",
                "source": source_record,
                "sink": sink_record,
                "boundary": f"{source_domain}_to_{sink_domain}",
                "context": route[len(route) // 2] if len(route) > 2 else route[0],
                "data_flow_supported": flow_supported,
                "flow_confidence": flow_confidence,
                "flow_status": "static_candidate",
                "evidence_level": "heuristic" if flow_supported else "limited",
                "evidence_reason": flow_reason,
                "warning": "Static candidate based on call-context reachability; this does not establish byte-level data flow.",
                **({
                    "tainted": True,
                    "taint_status": "tainted_path_candidate",
                } if taint_enabled else {}),
            })
            if max_paths is not None and len(results) >= max_paths:
                return results
    return results


def _canonical_analysis(result):
    """Preserve the full report while guaranteeing canonical graph fields."""
    analysis = dict(result)
    analysis.setdefault("findings", [])
    analysis.setdefault("functions", [])
    analysis.setdefault("edges", [])
    analysis.setdefault("unified_graph", {})
    analysis.setdefault("candidate_paths", [])
    analysis.setdefault("candidate_graph", {})
    analysis.setdefault("behavior_subgraph", {})
    analysis.setdefault("permissions", [])
    analysis.setdefault("components", [])
    analysis.setdefault("statistics", {})
    return analysis


def _training_analysis_view(result):
    """Return the minimal persisted view consumed by model training."""
    return compact_training_analysis(result)


def _cache_key(value):
    # One-shot dumps() is measurably faster than iterencode() chunking
    # for these payloads (measured ~3x on a 38k-function payload).
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _remove_path(path):
    """Best-effort removal of a cache file/dir; never fail an analysis."""
    try:
        if path is None:
            return
        path = Path(path)
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)
    except OSError:
        pass


def _read_cache(path):
    try:
        with Path(path).open(encoding="utf-8") as stream:
            value = json.load(stream)
        return value if isinstance(value, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def _write_cache(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    )
    try:
        # Stream to disk: graph-view payloads can be hundreds of MB, and
        # dumps() would need a second full-size string copy in memory.
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(
                value, stream,
                ensure_ascii=False, separators=(",", ":"), default=str,
            )
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _graph_views(
    functions,
    edges,
    findings,
    cache_root,
    fallback_file,
    fallback_container,
    apk_name,
    method_evidence=None,
    permissions=None,
    components=None,
    cutoff=None,
    max_paths=None,
    taint_enabled=False,
):
    """Build or load all graph/path views for one normalized analysis.

    Only the enriched candidate paths are persisted in the graph cache.
    The unified/behavior/candidate/source-sink views are deterministic
    functions of (functions, edges, findings, paths), and rebuilding
    them is cheaper than serializing and re-parsing hundreds of MB of
    derived graph JSON on every analysis.
    """
    cache_payload = {
        "version": "graph-cache-v8-taint-filtered-paths",
        "functions": functions,
        "edges": edges,
        "findings": findings,
        "method_evidence": method_evidence or {},
        "permissions": permissions or [],
        "components": components or [],
        "cutoff": cutoff,
        "max_paths": max_paths,
        "taint_enabled": bool(taint_enabled),
    }
    cache_path = Path(cache_root) / "graphs" / f"{_cache_key(cache_payload)}.json"
    cached = _read_cache(cache_path)
    cache_hit = cached is not None and "candidate_paths" in cached

    if cache_hit:
        paths = cached["candidate_paths"]
    else:
        graph = _build_candidate_search_graph(
            functions, edges, taint_enabled=taint_enabled,
        )
        paths = _unique_source_sink_paths(
            _one_minimal_path_per_pair(
                graph,
                findings,
                cutoff=cutoff,
                max_paths=max_paths,
                taint_enabled=taint_enabled,
            )
        )
        paths = enrich_paths(
            paths,
            method_evidence,
            {
                "permissions": permissions or [],
                "components": components or [],
            } if method_evidence is not None else None,
            # Complete instruction evidence is retained once in the Java cache.
            # Repeating it inside every candidate path makes training analyses
            # grow quadratically with the number of routes.
            include_method_evidence=False,
        )
        _write_cache(cache_path, {"candidate_paths": paths})

    detection_paths = [
        path for path in paths
        if path.get("path_role") == "primary_detection"
    ]
    unified_graph = build_unified_graph(
        functions,
        edges,
        fallback_file=str(fallback_file),
        fallback_container=fallback_container,
        include_metadata=False,
        compact=True,
    )
    behavior_subgraph = build_behavior_subgraph(
        functions,
        edges,
        findings,
        components=components or [],
        paths=paths,
        apk_name=apk_name,
    )
    candidate_graph = build_candidate_graph(paths)
    value = {
        "candidate_paths": paths,
        "detection_paths": detection_paths,
        "unified_graph": unified_graph,
        "behavior_subgraph": behavior_subgraph,
        "candidate_graph": candidate_graph,
        "source_sink_graph": _build_source_sink_view(paths, candidate_graph),
        "static_flow": static_flow_summary(paths),
    }
    return value, cache_hit, cache_path


# ---------------------------------------------------------------------------
# Single native library analysis
# ---------------------------------------------------------------------------

def analyze_library(
    binary_path,
    output_dir,
    sample_label=None,
    sample_class=None,
    sample_family=None,
    write_reports=True,
    write_evidence=True,
    max_paths=None,
    path_cutoff=None,
    abi="arm64-v8a",
    compress=False,
    build_graph_views=True,
    cleanup_cache=False,
    taint_enabled=False,
):
    binary_path = Path(binary_path).resolve()
    output_dir = Path(output_dir).resolve()

    output_dir.mkdir(parents=True, exist_ok=True)

    timings = {}
    started = time.perf_counter()

    # -------------------------------------------------------
    # Radare2 native analysis
    # -------------------------------------------------------

    native_data = None
    native_error = None
    native_cache = None
    graph_cache = None

    stage_started = time.perf_counter()

    try:
        native_cache = (
            shared_cache_dir(output_dir)
            / "radare2"
            / f"compact-v4-radare2-{sha256_file(binary_path)}.{abi}.json"
        )
        cached_native = _read_cache(native_cache)
        if cached_native is not None:
            native_data, native_error = cached_native.get("data"), cached_native.get("error")
        else:
            native_data, native_error = analyze_radare2(binary_path, abi)
            _write_cache(native_cache, {"data": native_data, "error": native_error})

    except Exception as exc:
        native_error = f"{type(exc).__name__}: {exc}"

    timings["native_backend"] = round(
        time.perf_counter() - stage_started,
        3,
    )

    functions = (
        native_data.get("functions", [])
        if native_data else []
    )

    edges = (
        native_data.get("edges", [])
        if native_data else []
    )

    findings = detect_findings(
        functions,
        [],
        [],
    )

    # -------------------------------------------------------
    # Graph and candidate paths
    # -------------------------------------------------------

    stage_started = time.perf_counter()
    if build_graph_views:
        graph_views, graph_cache_hit, graph_cache = _graph_views(
            functions,
            edges,
            findings,
            shared_cache_dir(output_dir),
            binary_path,
            binary_path.name,
            binary_path.name,
            cutoff=path_cutoff,
            max_paths=max_paths,
            taint_enabled=taint_enabled,
        )
    else:
        # The APK pipeline merges only this library's functions/edges/
        # findings and discards its graph views; building candidate paths,
        # unified/behavior graphs and their cache files for every native
        # library (160+ in some APKs) is pure overhead in that flow.
        graph_views = {
            "candidate_paths": [],
            "detection_paths": [],
            "unified_graph": {},
            "behavior_subgraph": {},
            "candidate_graph": {},
            "source_sink_graph": {},
            "static_flow": {},
        }
    paths = graph_views["candidate_paths"]
    detection_paths = graph_views["detection_paths"]

    timings["paths"] = round(
        time.perf_counter() - stage_started,
        3,
    )

    # -------------------------------------------------------
    # Behavioural and candidate graphs
    # -------------------------------------------------------

    unified_graph = graph_views["unified_graph"]
    behavior_subgraph = graph_views["behavior_subgraph"]
    candidate_graph = graph_views["candidate_graph"]
    source_sink_graph = graph_views["source_sink_graph"]

    # -------------------------------------------------------
    # Final result
    # -------------------------------------------------------

    result = {
        "schema_version": "0.3",
        "input": str(binary_path),
        "taint_enabled": bool(taint_enabled),
        "backend": native_data.get("backend", "radare2") if native_data else "radare2",
        "native_backend": native_data.get("native_backend", "radare2") if native_data else "radare2",
        "native_backend_error": native_error,
        "sample_label": sample_label,
        "sample_class": sample_class,
        "sample_family": sample_family,
        "permissions": [],
        "components": [],
        "functions": functions,
        "edges": edges,
        "unified_graph": unified_graph,
        "behavior_subgraph": behavior_subgraph,
        "findings": findings,
        "candidate_paths": paths,
        "detection_paths": detection_paths,
        "candidate_graph": candidate_graph,
        "source_sink_graph": source_sink_graph,
        "static_flow": graph_views["static_flow"],
        "advanced_static": {},
        "statistics": {
            "function_count": len(functions),
            "edge_count": len(edges),
            "instruction_count": (
                native_data.get("statistics", {}).get("instruction_count", 0)
                if native_data else 0
            ),
            "source_count": sum(
                f.get("kind") == "source"
                for f in findings
            ),
            "sink_count": sum(
                f.get("kind") == "sink"
                for f in findings
            ),
            "candidate_path_count": len(paths),
            "taint_path_count": sum(
                bool(path.get("tainted")) for path in paths
            ),
            "timings_seconds": {
                **timings,
                "total": round(
                    time.perf_counter() - started,
                    3,
                ),
            },
        },
        "limitations": [
            "Raw Capstone disassembly does not establish reliable function boundaries.",
            "Function-level call graphs and source-to-sink paths require function recovery.",
            "Indirect calls and dynamically generated calls may remain unresolved.",
            "Call-graph reachability does not establish byte-level taint flow.",
        ],
    }

    result_path = (
        output_dir
        / "modular"
        / "analysis"
        / ("analysis.json.gz" if compress else "analysis.json")
    )

    if write_reports:
        write_json(
            _canonical_analysis(result),
            result_path,
        )
        write_json(
            _training_analysis_view(result),
            result_path.with_name("training.json"),
            validate=False,
        )

    if cleanup_cache:
        # Analysis succeeded and every result is in memory/on disk as a
        # report; the cache files only served this run.
        _remove_path(native_cache)
        _remove_path(graph_cache)

    return result, result_path if write_reports else None


# ---------------------------------------------------------------------------
# APK / XAPK / XPK / APKS / APKM analysis
# ---------------------------------------------------------------------------

def analyze_apk(
    apk_path,
    output_dir,
    sample_label=None,
    sample_class=None,
    sample_family=None,
    workers=None,
    max_paths=None,
    path_cutoff=None,
    write_reports=True,
    compress=False,
    cleanup_cache=False,
    taint_enabled=False,
):
    apk_path = Path(apk_path).resolve()
    output_dir = Path(output_dir).resolve()

    output_dir.mkdir(parents=True, exist_ok=True)

    timings = {}
    started = time.perf_counter()

    def progress(stage, detail):
        """Emit a low-overhead, flushed progress line for long APK runs."""
        print(
            f"[analyze +{time.perf_counter() - started:8.1f}s] "
            f"{stage}: {detail}",
            flush=True,
        )

    progress("start", apk_path.name)

    cache_root = shared_cache_dir(output_dir)

    # -------------------------------------------------------
    # Prepare APK parts
    # -------------------------------------------------------

    stage_started = time.perf_counter()

    progress("prepare_apk", "reading archive and discovering APK parts")

    apk_parts = prepare_apk_parts(
        apk_path,
        output_dir,
        cache_dir=cache_root,
    )

    timings["prepare_apk"] = round(
        time.perf_counter() - stage_started,
        3,
    )
    progress("prepare_apk", f"found {len(apk_parts)} part(s)")

    # -------------------------------------------------------
    # Extract native libraries
    # -------------------------------------------------------

    stage_started = time.perf_counter()

    native_parts = []

    for part in apk_parts:
        progress("extract_native", f"reading {part.name}")
        extracted = extract_native_libraries(
            part,
            output_dir / "extracted" / part.stem,
            cache_dir=cache_root,
        )

        native_parts.extend(
            (library, part.stem)
            for library in extracted
        )

    progress("extract_native", f"found {len(native_parts)} native librar(y/ies)")

    libraries = [
        library for library, _part_name in native_parts
    ]

    timings["extract_native"] = round(
        time.perf_counter() - stage_started,
        3,
    )

    # -------------------------------------------------------
    # Analyze DEX files
    # -------------------------------------------------------

    stage_started = time.perf_counter()

    java_data = None
    java_path = None

    for index, part in enumerate(apk_parts):
        progress("dex", f"processing part {index + 1}/{len(apk_parts)}: {part.name}")
        try:
            current, current_path = analyze_dex(
                part,
                output_dir / "parts" / part.stem,
                cache_dir=cache_root / "java",
                write_output=False,
                progress=lambda stage, detail: progress(f"dex/{stage}", detail),
            )

        except Exception:
            if index == 0:
                raise
            continue

        if java_data is None:
            java_data = current
            java_path = current_path
        else:
            java_data["functions"].extend(
                current.get("functions", [])
            )
            java_data["edges"].extend(
                current.get("edges", [])
            )
            java_data["method_evidence"].update(
                current.get("method_evidence", {})
            )
            java_data["permissions"] = list(
                dict.fromkeys(
                    java_data.get("permissions", [])
                    + current.get("permissions", [])
                )
            )

        progress("dex", f"finished {part.name}")

    timings["dex"] = round(
        time.perf_counter() - stage_started,
        3,
    )

    if java_data is None:
        raise RuntimeError(
            f"No DEX data could be analyzed from APK/splits: {apk_path}"
        )

    # -------------------------------------------------------
    # Initialize Java graph
    # -------------------------------------------------------

    functions = list(java_data.get("functions", []))

    _annotate_function_locations(
        functions,
        apk_path,
        "classes.dex",
        "java",
    )

    edges = list(java_data.get("edges", []))

    findings = detect_findings(
        functions,
        [],
        [],
    )

    native_reports = []

    # -------------------------------------------------------
    # Analyze native libraries
    # -------------------------------------------------------

    def analyze_native(spec):
        library, part_name = spec

        library_name = Path(library).name

        report_dir = (
            output_dir
            / "modular"
            / "native"
            / f"{part_name}__{library_name}"
        )

        abi = Path(library).parent.name

        progress("native", f"processing {part_name}/{library_name} ({abi})")

        report, _ = analyze_library(
            library,
            report_dir,
            write_reports=False,
            write_evidence=False,
            max_paths=max_paths,
            path_cutoff=path_cutoff,
            abi=abi,
            build_graph_views=False,
            cleanup_cache=cleanup_cache,
            taint_enabled=taint_enabled,
        )

        progress("native", f"finished {part_name}/{library_name}")

        return report

    native_stage_started = time.perf_counter()

    progress("native", f"starting {len(native_parts)} librar(y/ies)")

    if len(native_parts) > 1 and (workers or 0) != 1:
        default_workers = min(
            len(native_parts),
            max(
                1,
                int(os.environ.get("NATIVESPECTER_WORKERS", "2")),
            ),
        )

        worker_count = workers or default_workers

        # Collect as_completed (preserving input order in the result list
        # the merge below zips against ``libraries``).  pool.map + the
        # ``with`` block's shutdown(wait=True) meant any exception -- e.g.
        # a caller-side SIGALRM timeout -- still blocked until every
        # worker finished; workers are now bounded by the radare2
        # subprocess timeout, and shutdown(wait=False) below lets an
        # error unwind promptly instead.
        pool = ThreadPoolExecutor(max_workers=worker_count)
        try:
            futures = {
                pool.submit(analyze_native, spec): index
                for index, spec in enumerate(native_parts)
            }
            native_reports = [None] * len(native_parts)
            for future in as_completed(futures):
                native_reports[futures[future]] = future.result()
        except BaseException:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        else:
            pool.shutdown(wait=True)
    else:
        native_reports = [
            analyze_native(spec)
            for spec in native_parts
        ]

    timings["native_libraries_wall"] = round(
        time.perf_counter() - native_stage_started,
        3,
    )
    progress("native", "all native libraries finished")

    # -------------------------------------------------------
    # Merge native functions, edges and findings
    # -------------------------------------------------------

    for library, report in zip(libraries, native_reports):
        library_name = Path(library).name
        prefix = f"{library_name}:"

        for native_function in report.get("functions", []):
            name = native_function.get("name")

            if not name:
                continue

            record = dict(native_function)
            record.update({
                "name": prefix + name,
                "language": "native",
                "file": library_name,
                "container": library_name,
            })
            functions.append(record)

        for edge in report.get("edges", []):
            caller = edge.get("caller")
            callee = edge.get("callee")

            if caller and callee:
                edges.append({
                    **edge,
                    "caller": prefix + caller,
                    "callee": prefix + callee,
                    "language": "native",
                })

        for original_finding in report.get("findings", []):
            finding = dict(original_finding)

            if finding.get("symbol"):
                finding["symbol"] = prefix + finding["symbol"]

            finding["file"] = library_name
            finding["container"] = library_name

            findings.append(finding)

    timings["native_libraries"] = round(
        sum(
            report.get("statistics", {})
            .get("timings_seconds", {})
            .get("total", 0)
            for report in native_reports
        ),
        3,
    )

    # -------------------------------------------------------
    # Resolve Java-to-native JNI bridges
    # -------------------------------------------------------

    native_functions = [
        fn for fn in functions
        if fn.get("language") == "native"
    ]

    progress("jni_bridges", "resolving Java-to-native bridges")

    jni = resolve_jni_bridges(
        java_data.get("functions", []),
        native_functions,
        method_evidence=java_data.get("method_evidence", {}),
        include_instruction_evidence=True,
    )

    _jni_stats = jni.get("statistics", {})
    progress(
        "jni_bridges",
        f"resolved {_jni_stats.get('resolved', 0)} bridge(s) "
        f"({_jni_stats.get('unresolved', 0)} unresolved)",
    )

    known_functions = {fn.get("name") for fn in functions if isinstance(fn, dict)}
    for bridge in jni.get("bridges", []):
        native_name = bridge.get("native")
        if not bridge.get("unresolved") or not native_name or native_name in known_functions:
            continue
        functions.append({
            "name": native_name,
            "language": "native",
            "type": "jni_unresolved",
            "is_external": True,
            "unresolved": True,
            "container": "unresolved-jni",
            "file": "unresolved-jni",
        })
        known_functions.add(native_name)

    edges.extend(bridge_edges(jni))

    # -------------------------------------------------------
    # Unified graph and candidate paths
    # -------------------------------------------------------

    stage_started = time.perf_counter()
    progress("graph", "building unified graph and candidate paths")
    graph_views, graph_cache_hit, graph_cache = _graph_views(
        functions,
        edges,
        findings,
        cache_root,
        apk_path,
        apk_path.name,
        apk_path.name,
        method_evidence=java_data.get("method_evidence", {}),
        permissions=java_data.get("permissions", []),
        components=java_data.get("manifest", {}).get("components", []),
        cutoff=path_cutoff,
        max_paths=max_paths,
        taint_enabled=taint_enabled,
    )
    paths = graph_views["candidate_paths"]
    detection_paths = graph_views["detection_paths"]

    timings["graph_and_paths"] = round(
        time.perf_counter() - stage_started,
        3,
    )
    progress("graph", f"finished ({len(paths)} candidate path(s))")

    # -------------------------------------------------------
    # Behavioural and candidate graphs
    # -------------------------------------------------------

    static_features = {}
    unified_graph = graph_views["unified_graph"]
    behavior_subgraph = graph_views["behavior_subgraph"]
    candidate_graph = graph_views["candidate_graph"]
    source_sink_graph = graph_views["source_sink_graph"]

    # -------------------------------------------------------
    # Final APK result
    # -------------------------------------------------------

    result = {
        "schema_version": "0.3",
        "input": str(apk_path),
        "taint_enabled": bool(taint_enabled),
        "backend": "androguard_plus_radare2",
        "native_backend": sorted({
            report.get("native_backend", "capstone_raw")
            for report in native_reports
        }),
        "training_sample": any(
            value is not None
            for value in (sample_label, sample_class, sample_family)
        ),
        "sample_label": sample_label,
        "sample_class": sample_class,
        "sample_family": sample_family,
        "java_graph": str(java_path) if java_path else None,
        "manifest": java_data.get("manifest", {}),
        "permissions": java_data.get("permissions", []),
        "components": java_data.get("manifest", {}).get("components", []),
        "apk_parts": [str(part) for part in apk_parts],
        "native_libraries": [
            Path(report.get("input", "native")).name
            for report in native_reports
        ],
        "functions": functions,
        "edges": edges,
        "unified_graph": unified_graph,
        "behavior_subgraph": behavior_subgraph,
        "findings": findings,
        "candidate_paths": paths,
        "detection_paths": detection_paths,
        "candidate_graph": candidate_graph,
        "source_sink_graph": source_sink_graph,
        "jni": jni,
        "static_features": static_features,
        "static_flow": graph_views["static_flow"],
        "advanced_static": {},
        "statistics": {
            "function_count": len(functions),
            "edge_count": len(edges),
            "source_count": sum(
                f.get("kind") == "source"
                for f in findings
            ),
            "sink_count": sum(
                f.get("kind") == "sink"
                for f in findings
            ),
            "candidate_path_count": len(paths),
            "taint_path_count": sum(
                bool(path.get("tainted")) for path in paths
            ),
            "timings_seconds": {
                **timings,
                "total": round(
                    time.perf_counter() - started,
                    3,
                ),
            },
        },
        "limitations": [
            "Radare2 native function recovery may miss indirect calls and opaque dispatch.",
            "Native routes require a recovered JNI or other cross-language bridge.",
            "Indirect calls and dynamically generated calls may remain unresolved.",
            "Paths are call-graph candidates and do not prove byte-level taint flow.",
            "JNI registration and dynamically generated calls may require manual correlation.",
        ],
    }

    result_path = (
        output_dir
        / "modular"
        / "analysis"
        / ("analysis.json.gz" if compress else "analysis.json")
    )

    if write_reports:
        write_json(
            _canonical_analysis(result),
            result_path,
        )
        write_json(
            _training_analysis_view(result),
            result_path.with_name("training.json"),
            validate=False,
        )

    if cleanup_cache:
        # This item succeeded: every result is in memory (and in the
        # reports above when enabled), so its cache entries -- per-part
        # extraction/DEX/container caches and the graph-path cache --
        # are dead weight.  They only ever served re-analysis of this
        # same APK, at a cost of hundreds of MB per item in datasets.
        _remove_path(output_dir / "extracted")
        _remove_path(graph_cache)
        for part in apk_parts:
            try:
                part_sha = sha256_file(part)
            except OSError:
                continue
            _remove_path(cache_root / "java" / f"compact-v2-{part_sha}.json")
            _remove_path(cache_root / "extracted" / part_sha)
            _remove_path(cache_root / "containers" / part_sha)
        try:
            _remove_path(cache_root / "containers" / sha256_file(apk_path))
        except OSError:
            pass

    progress("done", f"wrote {result_path}")

    return result, result_path if write_reports else None
