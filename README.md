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

## Custom native camera code

The inventory includes V4L2 and custom camera-wrapper candidates such as `v4l2_capture_frame`, `VIDIOC_DQBUF`, `VIDIOC_STREAMON` and `camera_read_frame`. These are candidate matches only. V4L2 request names such as `VIDIOC_DQBUF` are usually C preprocessor constants passed to `ioctl`, not exported ELF symbols, so robust detection should also inspect string literals and instruction context for paths such as `/dev/video0`, `open`/`openat`, `ioctl`, `mmap`, `poll`, `VIDIOC_REQBUFS`, `VIDIOC_S_FMT`, `VIDIOC_QBUF`, and `VIDIOC_DQBUF`.

Arbitrary application-defined C/C++ function names cannot be discovered from the JSON inventory alone. Add the wrapper names to the relevant `aliases` list, or extend the analyzer with binary string/constant and call-context heuristics.

The inventory also includes candidate screen-capture and keyboard-event APIs. Relevant native indicators include X11 `XGetImage`, Wayland screencopy, Android `AHardwareBuffer_lock`, custom names such as `capture_screen_frame`, Linux evdev markers such as `EV_KEY`, Android `AKeyEvent_getKeyCode`, Linux uinput markers such as `UI_DEV_CREATE`, and X11 `XTestFakeKeyEvent`. For stronger findings, correlate these symbols with `/dev/input/event*`, `/dev/uinput`, screenshot/image output functions, `ioctl`, `read`, `write`, and network sinks.

Native-to-Java/Kotlin transfers are also represented through JNI candidates such as `CallObjectMethod`, `SetByteArrayRegion`, `NewStringUTF`, `RegisterNatives`, and custom wrappers such as `send_frame_to_java`. Java-side targets include MediaProjection, Camera2, InputManager, and ClipboardManager methods. JNI function-table calls and Java method names are often indirect or present only as strings/signatures, so a complete detector should inspect `FindClass`, `GetMethodID`, `RegisterNatives`, JNI string signatures, and nearby call arguments in addition to ELF symbols.

## Inventory rescan by category

The current inventory contains 88 sources and 93 sinks. Entries now support an `api_type` field so findings can distinguish `native_or_legacy`, `jni`, `java_api`, and `custom_native` APIs. The field is copied into `analysis.json` findings.

| Category | Sources | Sinks |
|---|---|---|
| Device and system information | system properties, CPU/device configuration, identity, time, memory, sensors, audio metadata | device configuration, process control, scheduling and system control |
| Filesystem and mapped data | files, directories, metadata, `mmap`, shared memory, assets | file writes, deletion/rename, permissions, ownership, mounts, truncation |
| Network and IPC | `read`, `recv`, `recvmsg`, socket metadata, Binder parcels | `send`, `sendmsg`, `write`, TLS, HTTP, Binder transactions |
| Camera and V4L2 | `AImageReader`, camera metadata, `/dev/video*`, `VIDIOC_DQBUF`, custom frame readers | V4L2 configuration/streaming, `VIDIOC_QBUF`, camera capture control, frame publishing |
| Screen sharing and screenshots | X11/Wayland capture, `AHardwareBuffer_lock`, `capture_screen_frame` | X11 output, PNG/image writers, screenshot saving and frame upload |
| Keyboard and input events | Android key events, Linux evdev, `EV_KEY`, custom key readers | Linux uinput, `UI_DEV_CREATE`, X11 `XTestFakeKeyEvent`, Java input injection |
| Java/Kotlin bridge | JNI string/array reads, Java camera, clipboard, input and custom Java-returning methods | JNI method calls/field writes, Java MediaProjection, Camera2, ClipboardManager, InputManager, custom callbacks |
| Process, memory and dynamic code | module/process diagnostics and configuration | execution, dynamic loading, memory permissions, namespace and privilege changes |
| Media, audio and sensors | AAudio, media extractor/format, MIDI, sensor APIs | media codec/muxer, audio controls, sensor controls |
| Logging and diagnostics | diagnostic/process state reads | Android/system logging, abort diagnostics |

Java API entries are valid source or sink definitions in the JSON; they are not required to be ELF-exported symbols. Their `api_type` and `library` values identify them as Java-side or JNI boundary candidates, while aliases support JNI wrapper names and embedded method-name strings.

## Payload and execution routes

The inventory treats an image as a possible data carrier, not automatically as executable code. It now covers routes where image or file bytes are decoded, transformed, staged, interpreted, or passed across a Java/JNI/IPC boundary:

```text
camera or download
  -> image/file buffer
  -> PNG/JPEG/Bitmap decoder or custom parser
  -> file, mmap, shared memory, JNI, Binder, socket, or queue
  -> command interpreter, process execution, dynamic loader, or network sink
```

Relevant source candidates include `stbi_load`, `png_read_image`, `jpeg_read_header`, `AImageDecoder_decodeImage`, `BitmapFactory.decodeFile`, `load_image_payload`, and command/configuration readers. Relevant sinks include `system`, `execve`, `fexecve`, `memfd_create`, `dlopen`, `DexClassLoader`, `System.loadLibrary`, `Runtime.exec`, and custom image-payload execution wrappers.

An image may therefore be involved in several security-relevant roles: ordinary pixels, metadata, appended commands, steganographic data, a downloaded configuration, a script, a plugin, or executable bytes. The analyzer reports candidate routes; it does not execute payloads or prove that image bytes become commands/code without instruction-level and cross-process taint tracking.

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
