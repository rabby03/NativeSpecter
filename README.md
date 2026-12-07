# NativeSpecter

NativeSpecter performs Android APK source/sink analysis across Java/Dex code and native ELF libraries.

It combines:

- Androguard for Java/Dex API calls and call graphs.
- ELF parsing for native imports, exports, and dependencies.
- Radare2/r2pipe for lightweight native functions and direct call references.
- Optional Ghidra Headless for deeper native recovery.
- JNI and Java/native API matching.
- A focused device-information source and potential-sink inventory.
- Candidate source-to-sink path discovery.
- JSON, Graphviz DOT, and interactive HTML graph output.

The result is static call-graph reachability. It is not a byte-level taint engine and does not prove that source data reaches a sink.

## Requirements

- Python 3.9+
- `pyelftools`
- `androguard` for APK Java/Dex analysis
- `pyvis` for HTML graphs
- `pydot` and Graphviz for DOT graphs
- Radare2 (`r2`) and the Python `r2pipe` bridge for native call recovery
- Optional Ghidra 10.4+ or 11/12 for deeper native recovery

Install the Python dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
```

Set Ghidra only when opting into the slower backend:

```bash
export GHIDRA_HOME="$HOME/tools/ghidra"
```

`GHIDRA_HOME` must contain `support/analyzeHeadless`.

## Train and run the malware/path model

The optional PyTorch model uses the full unified Java/native graph for an
APK-level malware score and scores each existing `candidate_paths` route
independently. It does not replace NativeSpecter's deterministic source/sink
path discovery. Install the model dependency with:

```bash
pip install -e ".[ml]"
```

Use reviewed `sample_label` values (`benign` or `malicious`) in each analysis
or in its `modular/training/labels.json` sidecar. Train from a directory of
analysis outputs or a JSONL manifest:

```bash
python scripts/train_malware_model.py \
  --dataset ./labeled-analyses \
  --output ./models/nativespecter.pt
```

Classify a full analysis and return only paths whose learned score crosses
the threshold:

```bash
nativespecter classify ./results/modular/analysis/analysis.json \
  --model ./models/nativespecter.pt
```

Generate an evidence-grounded Flan-T5 explanation from the classifier JSON:

```bash
pip install -e ".[explain]"
python scripts/explain_malware.py \
  --analysis ./results/modular/analysis/analysis.json \
  --prediction ./prediction.json
```

Flan-T5 receives only the detector verdict, exact scored routes, and static
evidence. It is not used to invent or search paths.

The classifier uses `unified_graph` when present, falls back to function/edge
records for older reports, and marks compact fast reports as lower-quality
graph evidence. With no candidate paths it still returns an APK-level graph
verdict, but reports `no_candidate_path` or `analysis_incomplete` rather than
inventing a malicious route.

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
5. Runs Radare2 for native function and direct-call recovery.
6. Matches source and sink APIs.
7. Searches candidate Java-to-Java, Java-to-native, native-to-native, and native-to-Java routes when graph edges connect those domains.
8. Writes the fixed APK-level output files.

If Radare2/r2pipe is unavailable, Java/Dex and ELF-symbol fallback analysis still complete:

```bash
nativespecter analyze ./app.apk --out ./results
```

The default command is the lightweight static candidate-path report. It uses
Androguard plus Radare2 native recovery, exports only the compact model artifacts,
and skips expensive auxiliary passes and Ghidra. This is the recommended mode
for training and batch classification:

```bash
nativespecter analyze ./app.apk --out ./results
```

Use `--ghidra --full` only when deeper native function and call-edge recovery
is required. `--fast` remains accepted as a no-op compatibility flag.

Candidate paths are restricted to routes whose source can plausibly provide
data and whose sink is classified as an external data exit or exfiltration
channel. Entry points, process/timing controls, and generic memory-copy
helpers remain in the complete findings report but do not create candidate
routes. The CLI defaults to at most 500 paths while keeping hop search
unlimited. Set `--path-cutoff N` when a bounded search is preferred. Use
`--unbounded-paths` when the 500-path limit should also be removed.
Both fast and full modes select the shortest deterministic route for each
matching source/sink pair. Fast mode reduces report detail and instruction
payloads; it does not change route selection. Direct Python API callers can
still pass `None` for either limit when they require unbounded search.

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
ghidra_graph.json   When Ghidra succeeds in opt-in full mode.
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
exfiltration channels. Both fast and full modes select one shortest
deterministic route per matching pair. The CLI uses a path-count limit by
default while hop search remains unlimited:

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
  radare2.py             Lightweight Radare2 native call-graph extraction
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

### Train and detect with the graph model

The complete training pipeline uses `dataset/Goodware` and `dataset/Malware` by
default. It creates deterministic train/validation/test splits when the input
dataset is flat, caches APK analyses, and writes the checkpoint and evaluation
reports under `.nativespecter/`:

For every APK, training runs the compact static-analysis path (`fast=True`),
without Ghidra or visualization generation. The per-sample data retained for
training is limited to `modular/analysis/analysis.json`,
`modular/findings/source_sink.json`, and `modular/training/labels.json`.
Reusable native-library and DEX caches are kept separately under `.cache/` so
the APK does not need to be fully reprocessed on a resumed run.

The research pipelines use the default lightweight native backend and do not
require Ghidra.

```bash
python scripts/train_pipeline.py
```

For a quick smoke run, limit the number of APKs per class:

```bash
python scripts/train_pipeline.py --limit-per-class 3 --epochs 10
```

The separate detector accepts one APK and a trained checkpoint. It writes the
analysis, model prediction, and model-scored path report:

```bash
python scripts/detect_pipeline.py path/to/app.apk
python scripts/detect_pipeline.py path/to/app.apk \
  --model .nativespecter/model.pt --out detector-output
```

`path-report.json` includes the model-selected malicious paths, source/sink
descriptions, hop count, boundary channel, and static data-flow evidence.

For research experiments, the trainer also uses class-weighted graph loss,
validation-only threshold selection, early stopping, and reports accuracy,
precision, recall, specificity, F1, balanced accuracy, confusion counts, the
random seed, and model hyperparameters. The test set is evaluated only after
the validation threshold and best checkpoint have been selected.

Continual learning is resumable from the saved checkpoint. Place additional
labeled APKs in a dataset with the same `Goodware`/`Malware` layout and run:

```bash
python scripts/train_pipeline.py \
  --dataset new-labeled-dataset \
  --resume research-run/model.pt \
  --epochs 5 \
  --output-dir research-run
```

On resume, `--epochs` means additional epochs. The model weights, optimizer
state, encoder vocabulary, and cumulative epoch are restored. New categorical
values use the checkpoint's unknown bucket, keeping the feature schema
compatible across research rounds.
