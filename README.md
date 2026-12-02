# NativeSpecter v0.2.0

Native-only static-analysis starter framework for Android ELF shared libraries (`.so`). It follows an AndroSpecter-like workflow, but does not analyze DEX, Java or Kotlin bytecode.

## What is included

1. APK native-library extraction (`lib/<abi>/*.so`).
2. ELF metadata, imports, exports and dependencies using `pyelftools`.
3. Optional Ghidra Headless integration for function recovery and direct call references.
4. Native source/sink API inventory with contextual labels.
5. Candidate source/sink call-path discovery over the recovered call graph.
6. JSON, Graphviz DOT and interactive PyVis HTML export.
7. CLI, tests, configuration, example JSON and Ghidra script.

## Important scope statement

This release is a usable analysis framework and integration scaffold, **not yet a sound binary taint-analysis engine**. It detects source/sink symbol candidates and graph reachability. It does not yet prove that bytes read from a source are the same bytes passed to a sink. A real native taint engine needs instruction-level P-code/IR analysis, register and stack tracking, memory/pointer analysis, interprocedural summaries, indirect-call resolution and syscall modeling.

A symbol such as `read`, `write` or `ioctl` is context-dependent. `read` is not automatically camera access; `write` is not automatically network exfiltration. The analyzer marks these as generic candidates and requires resource/descriptor context.

## Requirements

- Python 3.9+
- Ghidra 10.4+ or 11.x (optional but recommended; install separately)
- `pyelftools` for ELF parsing
- `pyvis` for HTML graph output

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
```

Set the Ghidra installation directory:

```bash
export GHIDRA_HOME="$HOME/tools/ghidra"
```

`GHIDRA_HOME` must contain `support/analyzeHeadless`.

## Quick start

Inspect an ELF:

```bash
nativespecter inspect ./libfoo.so
```

Analyze one `.so`:

```bash
nativespecter analyze ./libfoo.so --out ./results
```

Analyze all `.so` files embedded in an APK:

```bash
nativespecter analyze ./sample.apk --out ./results
```

Without Ghidra, run ELF symbol/import matching only:

```bash
nativespecter analyze ./libfoo.so --no-ghidra --out ./results
```

Show source/sink matches and candidate paths:

```bash
nativespecter sources-sinks ./results/libfoo/analysis.json
nativespecter paths ./results/libfoo/analysis.json
```

Export graph:

```bash
nativespecter graph ./results/libfoo/analysis.json --format html --out ./callgraph.html
nativespecter graph ./results/libfoo/analysis.json --format dot --out ./callgraph.dot
```

## CLI

```text
nativespecter inspect ELF
nativespecter analyze INPUT [--out DIR] [--no-ghidra]
nativespecter sources-sinks ANALYSIS_JSON
nativespecter paths ANALYSIS_JSON [--max-paths N] [--cutoff N]
nativespecter graph ANALYSIS_JSON [--format html|dot] [--out FILE]
nativespecter export ANALYSIS_JSON [--format json|dot] [--out FILE]
nativespecter inventory [--kind sources|sinks|all]
```

## Analysis outputs

Each analyzed library produces:

- `analysis.json`: complete normalized result.
- `ghidra_graph.json`: Ghidra-recovered functions and call edges, when Ghidra succeeds.
- `elf.json`: ELF metadata, imported/exported symbols and dependencies.

For APK input, libraries are extracted under `OUT/extracted/<abi>/` and each library is analyzed into its own result directory.

## Inventory format

Edit `nativespecter/data/sources.json` and `sinks.json`. Example:

```json
{
  "api": "recv",
  "aliases": ["recv", "recvfrom", "recvmsg"],
  "library": "bionic_libc",
  "category": "network_input",
  "description": "Receives bytes from a socket",
  "taint_parameter": "buf",
  "confidence": "medium",
  "context_required": true
}
```

The `taint_parameter` field is a semantic annotation for a future taint engine; it is not yet used to prove propagation.

## Ghidra integration

The included script `ExportNativeGraph.py` runs inside Ghidra's Python/Jython environment. NativeSpecter invokes:

```text
$GHIDRA_HOME/support/analyzeHeadless
```

The script exports recovered functions, function signatures, entry addresses and direct call references. Results are then normalized into the NativeSpecter JSON schema.

Ghidra does not always recover every function or indirect call. Stripped binaries, obfuscation, jump tables, callbacks, virtual dispatch, function pointers and statically linked code can reduce coverage.

## Supported Android ABIs

The ELF frontend recognizes common machine types:
- `EM_ARM` (armeabi-v7a)
- `EM_AARCH64` (arm64-v8a)
- `EM_386` (x86)
- `EM_X86_64` (x86_64)

This is ELF metadata recognition, not a guarantee that every ABI-specific instruction sequence is fully analyzed.

## Validation

Run tests:

```bash
pytest -q
```

## Roadmap

- [x] APK `.so` extraction
- [x] ELF metadata and dynamic symbol extraction
- [x] Ghidra function/call-reference export
- [x] Native source/sink symbol matching
- [x] Candidate call-path queries
- [x] JSON / DOT / HTML export
- [ ] Indirect-call and function-pointer resolution improvements
- [ ] P-code argument/register/stack propagation
- [ ] Memory and pointer-aware taint tracking
- [ ] Syscall and inline-assembly modeling
- [ ] Interprocedural summaries for third-party libraries
- [ ] Ground-truth benchmark suite
