import json, os, shutil, subprocess, tempfile, zipfile
from pathlib import Path
import networkx as nx
from .elf import inspect_elf
from .inventory import detect_findings

def extract_native_libraries(apk_path, out_dir):
    out = Path(out_dir) / "extracted"
    out.mkdir(parents=True, exist_ok=True)
    found = []
    with zipfile.ZipFile(apk_path) as z:
        for name in z.namelist():
            if name.startswith("lib/") and name.endswith(".so"):
                target = out / Path(name).name
                # Preserve ABI directories to avoid same-name collisions.
                target = out / Path(name).parent.name / Path(name).name
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(name) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                found.append(str(target))
    return found

def run_ghidra(binary, out_json):
    home = os.environ.get("GHIDRA_HOME")
    if not home:
        return None, "GHIDRA_HOME is not set"
    headless = Path(home) / "support" / "analyzeHeadless"
    script = Path(__file__).parent / "ghidra_scripts"
    if not headless.exists():
        return None, "Ghidra analyzeHeadless not found under GHIDRA_HOME"
    with tempfile.TemporaryDirectory(prefix="nativespecter_") as tmp:
        project = Path(tmp) / "project"
        cmd = [str(headless), str(project), "NativeSpecter", "-import", str(binary),
               "-scriptPath", str(script), "-postScript", "ExportNativeGraph.py", str(out_json),
               "-deleteProject"]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if proc.returncode != 0 or not Path(out_json).exists():
            return None, proc.stdout[-5000:]
    with open(out_json, encoding="utf-8") as f:
        return json.load(f), None

def analyze_binary(binary, out_dir, use_ghidra=True):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    elf = inspect_elf(binary)
    ghidra_data, ghidra_error = (None, None)
    graph_file = out_dir / (Path(binary).name + ".ghidra.json")
    if use_ghidra:
        ghidra_data, ghidra_error = run_ghidra(binary, str(graph_file))
    functions = ghidra_data.get("functions", []) if ghidra_data else []
    edges = ghidra_data.get("edges", []) if ghidra_data else []
    findings = detect_findings(functions, elf.get("imports", []))
    graph = nx.DiGraph()
    for fn in functions:
        graph.add_node(fn["name"], entry=fn.get("entry"), kind="function")
    for edge in edges:
        graph.add_edge(edge["caller"], edge["callee"], site=edge.get("site"))
    source_names = {f["symbol"] for f in findings if f["kind"] == "source"}
    sink_names = {f["symbol"] for f in findings if f["kind"] == "sink"}
    # Resolve symbol labels to graph nodes when possible.
    source_nodes = [n for n in graph.nodes if n in source_names]
    sink_nodes = [n for n in graph.nodes if n in sink_names]
    paths = []
    for s in source_nodes:
        for t in sink_nodes:
            try:
                for p in nx.all_simple_paths(graph, s, t, cutoff=12):
                    paths.append({"nodes": p, "classification": "candidate_call_path",
                                  "warning": "Call reachability is not proof of data propagation."})
                    if len(paths) >= 500:
                        break
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                pass
            if len(paths) >= 500:
                break
        if len(paths) >= 500:
            break
    result = {
        "schema_version": "1.0",
        "input": os.path.abspath(binary),
        "elf": elf,
        "analysis_backend": "ghidra" if ghidra_data else "elf_symbols_only",
        "ghidra_error": ghidra_error,
        "functions": functions,
        "edges": edges,
        "findings": findings,
        "candidate_paths": paths,
        "limitations": [
            "Symbol matching identifies candidates, not malicious behavior.",
            "Candidate call paths do not prove that source data reaches a sink.",
            "Indirect calls, stripped symbols, static linking and unresolved external calls may be missed."
        ]
    }
    out_json = out_dir / "analysis.json"
    with out_json.open("w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    return result, str(out_json)
