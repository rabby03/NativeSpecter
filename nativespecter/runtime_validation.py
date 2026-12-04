"""Optional runtime evidence validation for static source-to-sink candidates.

The analyzer cannot prove concrete bytes from an APK/.so alone.  This module
consumes an instrumentation trace produced by Frida, a debugger, or an
emulator harness and verifies that the observed source token reached the
observed sink.  The trace format is intentionally plain JSON so collection
can happen outside NativeSpecter.
"""

import hashlib
import json
from pathlib import Path


def _digest(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(bytes(value)).hexdigest()


def validate_runtime_trace(paths, trace=None, trace_path=None):
    """Validate observed byte events against candidate paths.

    Each event may contain ``source``, ``sink``, ``token``, ``bytes`` (a JSON
    UTF-8 string or integer list), and optional ``sha256``.  A proof is only
    emitted when the same concrete digest is observed at both endpoints.
    """
    if trace is None and trace_path:
        with Path(trace_path).open(encoding="utf-8") as stream:
            trace = json.load(stream)
    trace = trace or {}
    events = trace.get("events", trace if isinstance(trace, list) else [])
    by_pair = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        raw = event.get("bytes")
        digest = event.get("sha256") or (_digest(raw) if raw is not None else None)
        key = (event.get("source"), event.get("sink"))
        by_pair.setdefault(key, []).append({**event, "sha256": digest})
    validated = []
    for path in paths or []:
        source = path.get("source", {}).get("symbol")
        sink = path.get("sink", {}).get("symbol")
        matches = []
        candidate_records = []
        for key in ((source, sink), (source, None), (None, sink), (None, None)):
            candidate_records.extend(by_pair.get(key, []))
        source_events = [item for item in candidate_records
                         if item.get("phase", "source") == "source"]
        sink_events = [item for item in candidate_records if item.get("phase") == "sink"]
        for left in source_events:
            for right in sink_events:
                if left.get("sha256") and left.get("sha256") == right.get("sha256"):
                    matches.append({"source_event": left, "sink_event": right,
                                    "sha256": left["sha256"]})
        validated.append({"source": source, "sink": sink, "runtime_verified": bool(matches),
                          "proof_level": "concrete_runtime_bytes" if matches else "not_verified",
                          "matches": matches,
                          "unresolved": [] if matches else ["matching_source_and_sink_bytes_not_observed"]})
    return {"paths": validated,
            "runtime_verified": any(item["runtime_verified"] for item in validated),
            "event_count": len(events),
            "mode": "trace_digest_validation",
            "collector": trace.get("collector") if isinstance(trace, dict) else None,
            "limitations": ["Proof quality depends on complete, trustworthy instrumentation coverage."]}
