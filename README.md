# NativeSpecter

NativeSpecter performs Android APK source/sink analysis across Java/Dex code and native ELF libraries.

It combines:

- Androguard for Java/Dex API calls and call graphs.
- ELF parsing for native imports, exports, and dependencies.
- Ghidra Headless for native functions and direct call references.
- JNI and Java/native API matching.
- A focused device-information source and potential-sink inventory.
- Candidate source-to-sink path discovery.
- JSON, Graphviz DOT, and interactive HTML graph output.

The result is static call-graph reachability. It is not a byte-level taint engine and does not prove that source data reaches a sink.

## Requirements

- Python 3.9+
- `pyelftools`
- `networkx`
- `androguard` for APK Java/Dex analysis
- `pyvis` for HTML graphs
- `pydot` and Graphviz for DOT graphs
- Ghidra 10.4+ or 11/12 for native function and call recovery

Install the Python dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
```

Set Ghidra before a full analysis:

```bash
export GHIDRA_HOME="$HOME/tools/ghidra"
```

`GHIDRA_HOME` must contain `support/analyzeHeadless`.

## Analyze an APK

Select an APK as the input:

```bash
nativespecter analyze ./app.apk --out ./results
```

Attach a label while creating a training sample:

```bash
nativespecter analyze ./app.apk --out ./results --set-label malicious
```

Valid labels are `benign`, `malicious`, `suspicious`, and `needs_review`. The label is recorded in `labels.json` as user-supplied training metadata. Optional class and family metadata can be attached with `--set-class` and `--set-family`:

```bash
nativespecter analyze ./app.apk --out ./results \
  --set-label malicious --set-class spyware --set-family credential-theft
```

Class and family values are free-form and are recorded in `analysis.json`,
`modular/findings/source_sink.json`, the suspicious-route graph, and `labels.json`.

The command automatically:

1. Reads the APK manifest and DEX files.
2. Builds the Java/API call graph with Androguard.
3. Extracts every `lib/<abi>/*.so` library.
4. Inspects native ELF metadata and symbols.
5. Runs Ghidra for native function and direct-call recovery.
6. Matches source and sink APIs.
7. Searches candidate Java-to-Java, Java-to-native, native-to-native, and native-to-Java routes when graph edges connect those domains.
8. Writes the fixed APK-level output files.

If Ghidra is unavailable or too slow, Java/Dex and ELF-symbol analysis still complete:

```bash
nativespecter analyze ./app.apk --no-ghidra --out ./results
```

For a lightweight static candidate-path report, use fast mode. It still runs
Ghidra for native function and call-edge recovery, but exports a compact graph
without instruction streams, skips expensive auxiliary passes, and omits
detailed graph/report artifacts. Use `--no-ghidra` as the fastest symbol-only
option when native recovery is not needed:

```bash
nativespecter analyze ./app.apk --fast --out ./results
```

Candidate paths are restricted to routes whose source can plausibly provide
data and whose sink is classified as an external data exit or exfiltration
channel. Entry points, process/timing controls, and generic memory-copy
helpers remain in the complete findings report but do not create candidate
routes. Use `--max-paths N` only when you want an explicit output limit;
without it, all semantic matches are retained.
Fast mode selects the shortest route for each matching source/sink pair, while
full mode retains detailed analysis and the 12-hop safety cutoff.

To inspect the emitted routes grouped by sink behavior category:

```bash
nativespecter paths ./results/modular/analysis/analysis.json --by-category
```

Use `--by-api` for sink-API groups, or combine both options for category →
API groups:

```bash
nativespecter paths ./results/modular/analysis/analysis.json --by-api
nativespecter paths ./results/modular/analysis/analysis.json --by-category --by-api
```

## Fixed APK outputs

The output directory always uses these names:

Fast mode writes a compact subset: `analysis.json`, source/sink findings,
candidate paths, labels, manifest, summary, features, and provenance. The
detailed IR, points-to, graph, and auxiliary reports are emitted only by the
full analysis mode.

```text
analysis.json       Compact or detailed analysis with semantic candidate routes.
labels.json         Sample-level training metadata; no placeholder per-path labels.
suspicous_source_to_sink.dot
                    Graphviz graph of the minimal suspicious routes.
suspicous_source_to_sink.html
                    Interactive graph of the minimal suspicious routes.
java_graph.json     Androguard Java/Dex graph.
graph.json          Unified Java/native graph.
graph.dot           Graphviz representation.
graph.html          Interactive graph visualization.

Additional additive outputs:

```text
findings.json             Normalized findings for downstream consumers.
features.json             Compact counts and static-analysis features.
manifest.json             Manifest permissions and components.
jni_bridges.json          Resolved and unresolved JNI evidence.
external_boundaries.json  Sink boundary/channel classifications.
summary.json              Compact analysis summary.
errors.json               Recoverable backend and Ghidra errors.
provenance.json           Input hash, Python/platform, backend, and timestamp.
ir.json                   Normalized IR-like functions, operations, and invocations.
points_to.json            Register aliases and abstract allocation summaries.
registered_jni.json       RegisterNatives evidence and method mappings.
icc_resolution.json       ICC operations, extra keys, and component candidates.
lifecycle_resolution.json Lifecycle callbacks mapped to manifest components.
reflection_resolution.json
                          Reflection literal targets and resolution status.
dynamic_loading_resolution.json
                          Dynamic library literal targets and resolution status.
modular/                  Organized copies of the original reports.
```

`modular/` groups copies into `analysis/`, `core/`, `java/`, `findings/`, `graphs/`,
`training/`, and `native/<abi>/<library>/`. The original root-level files are
kept for compatibility.

`modular/analysis/` additionally decomposes the combined report into
`functions.json`, `edges.json`, `findings.json`, `paths.json`, `jni.json`,
`registered_jni.json`, `lifecycle.json`, `icc.json`, `icc_resolution.json`,
`lifecycle_resolution.json`, `ir.json`, `points_to.json`, `reflection_resolution.json`,
`dynamic_loading_resolution.json`, `flow.json`, and `labels.json`, with
`index.json` describing the files.
```

Native per-library reports are stored below ABI/library directories and contain:

```text
elf.json
ghidra_graph.json   When Ghidra succeeds.
analysis.json
```

## Inspect results

```bash
nativespecter sources-sinks ./results/modular/findings/source_sink.json
nativespecter paths ./results/modular/analysis/analysis.json
nativespecter graph ./results/modular/analysis/analysis.json --format html --out graph.html
nativespecter graph ./results/modular/analysis/analysis.json --format dot --out graph.dot
```

Candidate paths are limited to sinks classified as external data exits or
exfiltration channels. Fast mode selects one shortest deterministic route per
matching pair; full mode keeps detailed bounded route enumeration. Set an
analysis limit explicitly when needed:

```bash
nativespecter analyze ./app.apk --fast --max-paths 100 --out ./results
```

## Analyze an ELF directly

```bash
nativespecter inspect ./libsample.so
nativespecter analyze ./libsample.so --out ./results
```

## Source and sink inventory

The focused inventory is stored in:

```text
nativespecter/data/sources.json
nativespecter/data/sinks.json
```

It currently covers device and user-sensitive sources such as:

- Android Secure Settings, including `android.secure.*` and `Settings.Secure.*`.
- Device/build identity and telephony information.
- Sensors, microphone, camera, clipboard, input events, contacts, and typed text.
- Native device access through `read`, `mmap`, `open`, and `ioctl`.
- JNI methods that transfer Java values to native code.
- Information-stealer collection stages spanning Java-to-Java, Java-to-native,
  native-to-native, native-to-Java, Binder, and Android/Linux HAL boundaries,
  including credential/autofill data, browser databases, process memory,
  procfs/sysfs, files, network identity, messages, and device telemetry.

Potential sinks include:

- Native and Java network output.
- File and persistent storage writes.
- Broadcast and Binder/IPC output.
- Clipboard and content-provider writes.
- Process execution and dynamic code loading.
- JNI transfers from native code into Java.
- Information-stealer persistence, staging, archiving, encryption, Binder/HAL
  control, and Java/native callback paths.
- Credential-stealer coverage for autofill, IME and accessibility fields,
  account/OAuth tokens, passwords, OTPs, WebAuthn/passkeys, browser logins,
  Android Keystore/KeyMint, Gatekeeper, Weaver, biometric, and secure-element
  paths across Java, JNI, Bionic/Linux, Binder, and HAL layers.

Entries identify their API family with fields such as `api_type` and `library`, including `java_api`, `jni`, `native_or_legacy`, `custom_native`, `android_java_api`, `android_jni`, `android_ndk`, and `bionic_libc`.

The matcher recognizes normal names, ELF version suffixes, Java descriptors, inner classes, and JNI spellings such as:

```text
Settings.Secure.getString
Landroid/provider/Settings$Secure;->getString(...)
Java_android_provider_Settings_00024Secure_getString
```

Display the inventory with:

```bash
nativespecter inventory --kind all
```

## Graph semantics

The graph stores call edges as `caller -> callee`. For source-to-sink discovery, NativeSpecter traces a source API back to common caller contexts and then forward to a sink. This supports routes such as:

```text
Java source -> Java method -> JNI/native method -> native sink
native source -> JNI bridge -> Java method -> Java sink
```

Indirect calls, callbacks, reflection, virtual dispatch, function pointers, stripped symbols, and JNI registration tables may reduce coverage. A reported path is a candidate route, not proof of malicious behavior or byte-level data propagation.

## Research foundations

NativeSpecter’s Java/native source-and-sink organization is informed by two
inter-language Android analysis studies:

- [JuCify: A Step Towards Android Code Unification for Enhanced Static Analysis](https://doi.org/10.1145/3510003.3512766)
  motivates treating Android bytecode and native C/C++ code as one analysis
  surface, including explicit Java-to-JNI/native and native-to-Java paths.
- [JN-SAF: Precise and Efficient NDK/JNI-aware Inter-language Static Analysis Framework for Security Vetting of Android Applications with Native Code](https://doi.org/10.1145/3243734.3243835)
  motivates JNI-aware source/sink modeling, native entry points, and
  context-sensitive inter-language dataflow across Java, JNI, and NDK code.

These ideas are reflected in the inventory’s `api_type`, `library`,
`taint_parameter`, `confidence`, and `context_required` fields, as well as in
the Java-to-native, native-to-Java, Bionic/Linux, Binder, and HAL categories.
The papers are conceptual foundations rather than embedded implementations:
NativeSpecter does not currently include their call-graph, points-to, native
binary-lifting, or summary-based analysis algorithms, and inventory entries are
defensive taxonomy records rather than copied paper datasets.

## Validation

Run the tests with:

```bash
pytest -q
```

The test suite covers graph traversal, mixed Java/native boundary types, API matching, Android Secure Settings, JNI mangling, and versioned ELF symbols.

## Project layout

```text
nativespecter/
  apk.py                 APK native-library extraction
  analyzer.py            APK, Java, and native orchestration
  dex.py                 Androguard Java/Dex graph extraction
  elf.py                 ELF metadata and symbol extraction
  ghidra.py              Ghidra Headless integration
  graph.py               Unified graph and source/sink paths
  inventory.py           API matching and finding generation
  exporters.py           JSON, DOT, and HTML export
  data/                  Source and sink inventories
  ghidra_scripts/        Ghidra graph export script
tests/                   Automated tests
```
### Cross-language static analysis

APK reports now add six conservative static-analysis layers:

1. Conventional `Java_...` JNI export resolution, unresolved JNI evidence, and explicit Java-to-native graph edges.
2. One graph containing Java, native, and JNI-boundary nodes.
3. Candidate route propagation metadata describing source-to-sink steps and argument-tracking limits.
4. Alias/points-to metadata with a conservative symbol-identity mode; it never claims sound byte-level proof.
5. Manifest component, lifecycle callback, and inter-component communication evidence.
6. Reflection and dynamic-library loading evidence from recovered API names.

These fields are available in `analysis.json` and
`modular/findings/source_sink.json` under `jni`, `static_features`,
`static_flow`, and each path's `alias_analysis`. Candidate paths remain review
findings, not confirmed malware or taint flows.
