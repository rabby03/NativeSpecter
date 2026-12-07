"""Compact Radare2 native call-graph extraction."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from .cache_utils import sha256_file


def _number(value):
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _name(value):
    value = str(value or "")
    for prefix in ("sym.imp.", "sym.", "fcn."):
        if value.startswith(prefix):
            return value[len(prefix):]
    return value


def _json(r2, command, default):
    """Run a JSON-producing r2 command without cmdj's stderr side effect.

    ``r2pipe.cmdj`` writes a diagnostic to stderr before returning ``None``
    when a response is truncated or contains invalid JSON.  This is common
    for large ``agj``/``aflj`` responses when several r2 processes are being
    used concurrently.  Parse the raw response here so the analyzer can
    retry once and then use its normal partial-report fallback quietly.
    """
    for _ in range(2):
        try:
            raw = r2.cmd(command)
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="replace")
            if not raw:
                return default
            value = json.loads(raw)
            return value if value is not None else default
        except (json.JSONDecodeError, TypeError, ValueError, OSError):
            continue
        except Exception:
            return default
    return default


def analyze_radare2(binary_path, fast=True, cache_dir=None):
    """Return a small native report or ``(None, reason)``."""
    if shutil.which("r2") is None:
        return None, "radare2 executable not found"
    try:
        import r2pipe
    except ImportError:
        return None, "r2pipe is not installed"

    binary_path = Path(binary_path).resolve()
    cache_path = None
    if cache_dir:
        # v2 fast extraction uses one indexed analysis-graph request
        # rather than per-function pdfj requests.
        mode = "fast-v2" if fast else "full"
        cache_path = Path(cache_dir).resolve() / f"{sha256_file(binary_path)}.{mode}.json"
        try:
            if cache_path.is_file():
                with cache_path.open(encoding="utf-8") as stream:
                    cached = json.load(stream)
                if isinstance(cached, dict) and cached.get("schema_version") == "1.0":
                    cached["input"] = str(binary_path)
                    return cached, None
        except (OSError, ValueError, TypeError):
            # A partial/old cache must never prevent a fresh native scan.
            pass
    try:
        r2 = r2pipe.open(str(binary_path), flags=["-2"])
    except Exception as exc:
        return None, f"could not open Radare2: {exc}"

    try:
        r2.cmd("e scr.color=false")
        r2.cmd("aa; aac" if fast else "aaa")
        imports = _json(r2, "iij", [])
        symbols = _json(r2, "isj", [])
        recovered = _json(r2, "aflj", [])
        address_to_name = {}
        import_names = set()
        for item in imports:
            if not isinstance(item, dict):
                continue
            name = _name(item.get("name"))
            if not name:
                continue
            import_names.add(name)
            for key in ("plt", "vaddr", "offset", "addr"):
                address = _number(item.get(key))
                if address is not None:
                    address_to_name[address] = name

        functions = {}
        for item in recovered + symbols:
            if not isinstance(item, dict):
                continue
            name = _name(item.get("name") or item.get("realname"))
            if not name:
                continue
            address = next((_number(item.get(key)) for key in ("offset", "vaddr", "addr")
                            if _number(item.get(key)) is not None), None)
            functions.setdefault(name, {
                "name": name, "language": "native",
                "api_type": "native_or_legacy", "address": address,
            })
            if address is not None:
                address_to_name.setdefault(address, name)
        for name in sorted(import_names):
            functions.setdefault(name, {
                "name": name, "language": "native",
                "api_type": "native_or_legacy", "is_external": True,
            })

        edges = []
        edge_keys = set()

        def add_edge(caller, target, resolution):
            callee = address_to_name.get(target)
            if not callee or callee == caller:
                return
            key = (caller, callee)
            if key in edge_keys:
                return
            edge_keys.add(key)
            edges.append({
                "caller": caller, "callee": callee,
                "kind": "native_call", "language": "native",
                "resolution": resolution,
            })

        if fast:
            # ``aflj`` already contains Radare2's indexed call references.
            # Avoid one ``pdfj`` subprocess/JSON traversal per function: on
            # large or packed libraries that quadratic-looking Python/r2pipe
            # boundary dominates the otherwise lightweight fast scan.
            for item in recovered:
                if not isinstance(item, dict):
                    continue
                caller = _name(item.get("name") or item.get("realname"))
                for reference in item.get("callrefs", []) or []:
                    if isinstance(reference, dict):
                        target = next((_number(reference.get(key)) for key in
                                       ("addr", "at", "jump", "refptr")
                                       if _number(reference.get(key)) is not None), None)
                    else:
                        target = _number(reference)
                    if caller and target is not None:
                        add_edge(caller, target, "radare2_callref_index")

            # Older Radare2 builds do not expose ``callrefs`` in ``aflj``.
            # In that case request the complete analysis graph once instead
            # of falling back to one ``pdfj`` command per function.
            if not edges:
                analysis_graph = _json(r2, "agj", [])
                for item in analysis_graph if isinstance(analysis_graph, list) else []:
                    if not isinstance(item, dict):
                        continue
                    caller = _name(item.get("name") or item.get("realname"))
                    for block in item.get("blocks", []) or []:
                        for operation in block.get("ops", []) if isinstance(block, dict) else []:
                            if not isinstance(operation, dict):
                                continue
                            lowered = str(operation.get("opcode") or operation.get("disasm") or "").lower()
                            if any(marker in lowered for marker in (
                                "registernatives", "jninativemethod", "callmethod",
                                "getmethodid", "getstaticmethodid", "jnionload",
                            )):
                                function = functions.get(caller)
                                if function is not None:
                                    function.setdefault("instructions", []).append(lowered)
                            target = next((_number(operation.get(key)) for key in
                                           ("jump", "ptr", "refptr")
                                           if _number(operation.get(key)) is not None), None)
                            if caller and target is not None:
                                add_edge(caller, target, "radare2_analysis_graph")
                for function in functions.values():
                    if function.get("instructions"):
                        function["instructions"] = sorted(set(function["instructions"]))
        else:
            for function in list(functions.values()):
                address = function.get("address")
                if address is None:
                    continue
                disassembly = _json(r2, f"pdfj @ {address}", {})
                operations = disassembly.get("ops", []) if isinstance(disassembly, dict) else []
                hints = []
                for operation in operations:
                    if not isinstance(operation, dict):
                        continue
                    text = str(operation.get("opcode") or operation.get("disasm") or "")
                    lowered = text.lower()
                    if any(marker in lowered for marker in (
                        "registernatives", "jninativemethod", "callmethod",
                        "getmethodid", "getstaticmethodid", "jnionload",
                    )):
                        hints.append(text)
                    if operation.get("type") not in {"call", "rcall"} and not lowered.startswith(("call ", "bl ", "blx ")):
                        continue
                    target = next((_number(operation.get(key)) for key in ("jump", "ptr", "refptr")
                                   if _number(operation.get(key)) is not None), None)
                    if target is not None:
                        add_edge(function["name"], target, "radare2_direct_call")
                if hints:
                    function["instructions"] = sorted(set(hints))

        report = {
            "schema_version": "1.0", "input": str(binary_path), "backend": "radare2",
            "native_backend": "radare2", "functions": list(functions.values()),
            "edges": edges, "findings": [],
        }
        if cache_path:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = cache_path.with_name(f".{cache_path.name}.{os.getpid()}.tmp")
            try:
                with temporary.open("w", encoding="utf-8") as stream:
                    json.dump(report, stream, separators=(",", ":"))
                temporary.replace(cache_path)
            finally:
                temporary.unlink(missing_ok=True)
        return report, None
    except Exception as exc:
        return None, f"Radare2 analysis failed: {type(exc).__name__}: {exc}"
    finally:
        try:
            r2.quit()
        except Exception:
            pass
