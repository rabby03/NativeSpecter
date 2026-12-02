# NativeSpecter

NativeSpecter is an initial, native-only Android ELF analysis framework inspired by the workflow of AndroSpecter. It is designed for `.so` libraries and native ELF binaries, not Java/Kotlin bytecode.

## Current capabilities

- Inspect ELF metadata, architecture, dynamic imports/exports (requires `pyelftools`).
- Run Ghidra Headless analysis and export recovered functions and direct call edges.
- Match function/import names against an editable native source/sink inventory.
- Query call-graph reachability and candidate source-to-sink paths.
- Export JSON, DOT, and interactive HTML (HTML requires `pyvis`).

## Important limitations

This is a working starter framework, not a complete sound native taint analyzer. A call path from a source-labelled function to a sink-labelled function is only a **candidate**. It does not prove that the same bytes flow between them. Reliable data-flow analysis needs argument/return propagation, memory and pointer analysis, indirect-call resolution, library summaries, and validation against ground truth. Stripped binaries, static linking, wrappers, syscalls, and function pointers can reduce coverage.

`read()` and `write()` are context-dependent: they are not automatically camera sources or network sinks. NativeSpecter labels them only as generic input/output candidates unless additional descriptor/resource evidence is available.

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
```

Without optional packages, CLI help and JSON/DOT operations are still available. `pyelftools` is needed for ELF inspection; `pyvis` is needed for interactive HTML.

## Configure Ghidra

Install Ghidra separately and set `GHIDRA_HOME` to its installation directory:

```bash
export GHIDRA_HOME="$HOME/tools/ghidra"
```

Run:

```bash
nativespecter analyze ./libexample.so --out ./analysis
```

If Ghidra is configured, NativeSpecter invokes `support/analyzeHeadless` and its bundled script to export functions and direct call references. Otherwise it performs ELF symbol/import analysis only.

## Commands

```bash
nativespecter inspect libexample.so
nativespecter analyze libexample.so --out analysis
nativespecter analyze app.apk --out analysis
nativespecter sources-sinks analysis/analysis.json
nativespecter paths analysis/analysis.json
nativespecter graph analysis/analysis.json --format html --out callgraph.html
nativespecter export analysis/analysis.json --format dot --out callgraph.dot
```

APK support extracts `lib/<abi>/*.so` entries into the analysis output directory and analyzes each library separately.

## Output model

- `elf`: ELF metadata and symbols
- `functions`: recovered functions
- `edges`: caller-to-callee edges
- `findings`: source/sink symbol matches
- `candidate_paths`: graph paths from source-labelled to sink-labelled functions

## Extending the inventory

Edit `nativespecter/data/sources.json` and `nativespecter/data/sinks.json`. Each entry supports:

```json
{
  "api": "recv",
  "aliases": ["recv", "__recv"],
  "library": "bionic_libc",
  "category": "network_input",
  "description": "Receives bytes from a socket",
  "taint_parameter": "buf",
  "confidence": "medium",
  "context_required": true
}
```

Do not interpret a symbol match as proof of maliciousness. Validate the resource descriptor, arguments, call context, and data flow.
# NativeSpencer
# NativeSpecter
