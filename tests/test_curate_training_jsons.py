import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "curate_training_jsons",
    Path(__file__).resolve().parents[1] / "scripts" / "curate_training_jsons.py",
)
curate_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(curate_module)


def _compact_analysis():
    # Indexes: 0=S, 1=B1, 2=B2, 3=X, 4=K, 5=K2, 6=phantom hub
    nodes = [
        {"id": name, "entity_type": "java_method", "language": "java"}
        for name in ("S", "B1", "B2", "X", "K", "K2")
    ]
    nodes.append({
        "id": "<unresolved-native>:Java_com_acme_B",
        "entity_type": "native_function",
        "language": "native",
        "is_external": True,
    })
    edges = [
        [0, 1], [1, 6], [6, 2],          # phantom shortcut B1 -> P -> B2
        [2, 4],                          # B2 -> K (real)
        [0, 3], [3, 2], [2, 5],          # real S -> X -> B2 -> K2
    ]
    return {
        "schema_version": "0.3",
        "sample_label": "malicious",
        "path_node_encoding": "behavior_index",
        "behavior_subgraph": {"nodes": nodes, "edges": edges},
        "candidate_graph": {"nodes": [], "edges": []},
        "source_sink_graph": {"trees": []},
        "findings": [
            {"kind": "source", "symbol": "S"},
            {"kind": "sink", "symbol": "K"},
            {"kind": "sink", "symbol": "K2"},
        ],
        "detection_paths": [{
            "path_id": "path_000000",
            "nodes": [0, 1, 6, 2, 4],
            "source": {"symbol": "S"},
            "sink": {"symbol": "K"},
        }],
        "candidate_paths": [
            {"path_id": "path_000000", "nodes": [0, 1, 6, 2, 4]},
            {"path_id": "path_000001", "nodes": [0, 3, 2, 5]},
        ],
    }


def _decoded_paths(compact, key):
    nodes = compact["behavior_subgraph"]["nodes"]
    identities = [
        node.get("id") or node.get("name") for node in nodes
    ]
    return [
        [
            identities[node] if isinstance(node, int) else node
            for node in path["nodes"]
        ]
        for path in compact[key]
    ]


def test_curation_removes_phantom_and_reroutes_over_real_edges():
    compact, report = curate_module.curate(_compact_analysis())

    assert "<unresolved-native>" not in str(compact)
    assert report["phantom_nodes"] == 1
    assert report["pairs_recovered"] == 1
    assert report["pairs_lost"] == 0

    detection = _decoded_paths(compact, "detection_paths")
    # Phantom shortcut S->B1->P->B2->K replaced by real S->X->B2->K.
    assert detection == [["S", "X", "B2", "K"]]
    # The clean candidate path survives verbatim (as an identity record).
    assert ["S", "X", "B2", "K2"] in _decoded_paths(compact, "candidate_paths")
    assert compact["path_node_encoding"] == "behavior_index"


def test_curation_keeps_paths_with_nodes_outside_behavior_graph():
    # Native-heavy APKs: some candidate path nodes (native internals) were
    # pruned from behavior_subgraph, so those paths stay string-encoded.
    analysis = _compact_analysis()
    analysis["candidate_paths"].append(
        {"path_id": "path_000002", "nodes": ["libx.so:func_a", "S", "X", "B2", "K2"]}
    )
    compact, report = curate_module.curate(analysis)
    assert report["pairs_recovered"] == 1
    routes = _decoded_paths(compact, "candidate_paths")
    assert ["libx.so:func_a", "S", "X", "B2", "K2"] in routes


def test_curation_is_idempotent_on_clean_input():
    compact, _ = curate_module.curate(_compact_analysis())
    again, report = curate_module.curate(compact)
    assert again is None
    assert report["phantom_nodes"] == 0
