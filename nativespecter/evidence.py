"""Evidence enrichment for source-to-sink reports.

This module records static evidence and deliberately does not claim taint
proof when only a call-graph route is available.
"""

import re


URL_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)
STRING_RE = re.compile(r"\"([^\"]{1,300})\"")


def manifest_evidence(apk):
    """Extract permissions and component exposure from an Androguard APK."""
    permissions = sorted(apk.get_permissions() or [])
    components = []
    manifest_components = {}
    try:
        root = apk.get_android_manifest_xml()
        type_names = {"activity", "service", "receiver", "provider"}
        for element in root.iter():
            kind = str(element.tag).rsplit("}", 1)[-1]
            if kind not in type_names:
                continue
            attrs = {str(k).rsplit("}", 1)[-1]: v for k, v in element.attrib.items()}
            actions = []
            for child in element.iter():
                if str(child.tag).rsplit("}", 1)[-1] == "action":
                    child_attrs = {str(k).rsplit("}", 1)[-1]: v for k, v in child.attrib.items()}
                    if child_attrs.get("name"):
                        actions.append(child_attrs["name"])
            name = attrs.get("name")
            if name:
                manifest_components[(kind, name)] = {
                    "exported": (
                        str(attrs["exported"]).lower() == "true"
                        if "exported" in attrs else None
                    ),
                    "permission": attrs.get("permission"),
                    "intent_actions": sorted(set(actions)),
                }
    except Exception:
        pass
    getters = (
        ("activity", "get_activities"),
        ("service", "get_services"),
        ("receiver", "get_receivers"),
        ("provider", "get_providers"),
    )
    for kind, getter_name in getters:
        try:
            names = getattr(apk, getter_name)() or []
        except Exception:
            names = []
        for name in names:
            details = manifest_components.get((kind, name), {})
            components.append({
                "type": kind,
                "name": name,
                "exported": details.get("exported"),
                "permission": details.get("permission"),
                "intent_actions": details.get("intent_actions", []),
                "evidence": "manifest_component_declared",
            })
    return {"permissions": permissions, "components": components}


def _method_text(method):
    lines = []
    try:
        for instruction in method.get_instructions():
            lines.append(str(instruction))
    except Exception:
        pass
    return "\n".join(lines)


def collect_method_evidence(call_graph):
    """Collect constants and invocation text from methods when available."""
    evidence = {}
    for node in call_graph.nodes:
        try:
            name = f"{node.get_class_name()}->{node.get_name()}{node.get_descriptor()}"
        except Exception:
            continue
        text = _method_text(node)
        evidence[name] = {
            "strings": sorted(set(STRING_RE.findall(text))),
            "urls": sorted(set(URL_RE.findall(text))),
            "instructions": text.splitlines(),
        }
    return evidence


def _path_method_evidence(path, method_evidence):
    result = []
    for node in path.get("nodes", []):
        item = method_evidence.get(node)
        if item:
            result.append({"method": node, **item})
    return result


def enrich_paths(paths, method_evidence=None, manifest=None):
    """Attach source/sink evidence and conservative boundary assessment."""
    method_evidence = method_evidence or {}
    manifest = manifest or {"permissions": [], "components": []}
    enriched = []
    for path in paths:
        item = dict(path)
        source = item.get("source", {})
        sink = item.get("sink", {})
        method_evidence_items = _path_method_evidence(item, method_evidence)
        strings = sorted({s for method in method_evidence_items for s in method["strings"]})
        urls = sorted({u for method in method_evidence_items for u in method["urls"]})
        sink_category = str(sink.get("api", ""))
        sink_text = f"{sink.get('api', '')} {sink.get('symbol', '')}".lower()
        file_sink = any(token in sink_text for token in ("file", "outputstream", "openfile"))
        broadcast_sink = "broadcast" in sink_text
        network_sink = any(token in sink_text for token in ("http", "socket", "send", "ssl_write", "url"))
        external_components = [
            c for c in manifest.get("components", [])
            if c.get("exported") is True
        ]
        if network_sink:
            leaves_app = True
            channel = "network"
        elif broadcast_sink and external_components:
            leaves_app = True
            channel = "exported_broadcast_or_component"
        elif file_sink:
            leaves_app = False
            channel = "private_file_or_unknown_file_scope"
        else:
            leaves_app = "unknown"
            channel = "unknown"
        item["source_evidence"] = {
            "api": source.get("api"),
            "symbol": source.get("symbol"),
            "category": source.get("api_domain"),
            "confidence": "catalog_match",
        }
        item["sink_evidence"] = {
            "api": sink.get("api"),
            "symbol": sink.get("symbol"),
            "category": sink_category,
            "file_names": [s for s in strings if "." in s or "/" in s],
            "urls": urls,
            "broadcast_actions": [s for s in strings if "." in s and " " not in s],
            "permissions": manifest.get("permissions", []),
        }
        item["data_flow"] = {
            "proven": False,
            "source_value": None,
            "sink_argument": sink.get("taint_parameter"),
            "steps": [
                "Source and sink are connected by a static call-graph route.",
                "Argument-level propagation was not proven by this analyzer.",
            ],
            "method_evidence": method_evidence_items,
        }
        item["boundary_evidence"] = {
            "data_leaves_app": leaves_app,
            "channel": channel,
            "external_components": external_components,
        }
        item["assessment"] = {
            "classification": "potential_malicious_activity",
            "risk": "needs_review",
            "malware_confirmed": False,
            "reason": "Sensitive source reaches a potentially dangerous sink; manual validation is required.",
        }
        enriched.append(item)
    return enriched


def label_template(paths, sample_label=None, sample_class=None, sample_family=None):
    """Create an unlabeled analyst-review sidecar without inventing labels."""
    label = sample_label or "unlabeled"
    training_sample = any(value is not None for value in (sample_label, sample_class, sample_family))
    return {
        "schema_version": "0.1",
        "training_sample": training_sample,
        "sample_label": label,
        "sample_class": sample_class,
        "sample_family": sample_family,
        "label_source": "user_supplied_cli" if training_sample else "unlabeled",
        "description": "Human verification labels for source-to-sink findings.",
        "labels": [
            {
                "source": p.get("source", {}).get("symbol"),
                "sink": p.get("sink", {}).get("symbol"),
                "label": label,
                "class": sample_class,
                "family": sample_family,
                "confidence": "user_supplied" if training_sample else "unreviewed",
                "analyst": None,
                "reason": None,
            }
            for p in paths
        ],
    }


def compact_suspicious_path(path):
    """Return a readable, evidence-focused representation for the suspicious report."""
    source = path.get("source", {})
    sink = path.get("sink", {})
    nodes = path.get("nodes", [])
    data_flow = path.get("data_flow", {})
    sink_evidence = path.get("sink_evidence", {})
    return {
        "path_id": f"{source.get('api', source.get('symbol'))}_to_{sink.get('api', sink.get('symbol'))}",
        "source": {
            "api": source.get("api"),
            "symbol": source.get("symbol"),
            "category": source.get("api_domain"),
        },
        "sink": {
            "api": sink.get("api"),
            "symbol": sink.get("symbol"),
            "category": sink.get("api_domain"),
        },
        "route": {
            "steps": nodes,
            "length": max(0, len(nodes) - 1),
            "boundary": path.get("boundary"),
            "context": path.get("context"),
        },
        "evidence": {
            "data_flow": {
                "proven": bool(data_flow.get("proven", False)),
                "source_value": data_flow.get("source_value"),
                "sink_argument": data_flow.get("sink_argument"),
                "steps": data_flow.get("steps", []),
            },
            "sink": {
                "file_names": sink_evidence.get("file_names", []),
                "urls": sink_evidence.get("urls", []),
                "broadcast_actions": sink_evidence.get("broadcast_actions", []),
            },
            "boundary": path.get("boundary_evidence", {}),
        },
        "assessment": {
            "classification": "potential_malicious_activity",
            "risk": "needs_review",
            "malware_confirmed": False,
            "reason": "Sensitive source reaches a potentially dangerous sink; manual validation is required.",
        },
    }
