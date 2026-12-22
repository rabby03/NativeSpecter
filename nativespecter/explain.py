"""Evidence-grounded explanation helpers.

The detector decides the APK/path verdict.  This module only formats that
decision and the NativeSpecter evidence for a language model, then returns
structured text for downstream consumers.  It never asks the language model to
discover or alter graph paths.

It also provides deterministic, human-readable normalization for malicious
paths so reports remain useful even when no LLM is loaded.
"""

from __future__ import annotations

import json
import re
from pathlib import Path


_JAVA_METHOD_RE = re.compile(r"^L(?P<class>[^;]+);->(?P<method>[^\(]+)\(.*$")
_NATIVE_ADDR_RE = re.compile(r"^(?P<lib>[^:]+\.so):(?P<sym>.+)$")


def normalize_node_name(node):
    """Convert a raw graph node/symbol into a human-readable label."""
    if not isinstance(node, str):
        return str(node)
    value = node.strip()
    if not value:
        return "unknown"

    m = _JAVA_METHOD_RE.match(value)
    if m:
        cls = m.group("class").replace("/", ".")
        simple = cls.rsplit(".", 1)[-1]
        method = m.group("method")
        if method == "<init>":
            method = simple
        return f"{simple}.{method}()"

    m = _NATIVE_ADDR_RE.match(value)
    if m:
        lib = Path(m.group("lib")).name
        sym = m.group("sym")
        if sym.startswith("sym."):
            sym = sym[4:]
        elif re.fullmatch(r"[0-9a-fA-F]+", sym):
            sym = f"sub_{sym.lower()}"
        return f"{lib}!{sym}()"

    # Java class-like symbol without method signature
    if value.startswith("L") and value.endswith(";"):
        return value[1:-1].replace("/", ".").rsplit(".", 1)[-1]

    if "/" in value and "." not in value:
        return value.rsplit("/", 1)[-1]

    return value


def format_short_path(nodes, max_nodes=6):
    """Render a compact route like route1 -> route2 -> route3."""
    names = [normalize_node_name(n) for n in (nodes or []) if n]
    if not names:
        return "(empty path)"
    if len(names) <= max_nodes:
        return " -> ".join(names)
    head = names[: max_nodes - 2]
    return " -> ".join([*head, "...", names[-1]])


def _clean_text(value, limit=180):
    text = str(value or "").strip()
    text = re.sub(r"\s+", " ", text)
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def normalize_path(path):
    """Return a deterministic human-readable view of a scored path."""
    source = path.get("source", {}) or {}
    sink = path.get("sink", {}) or {}
    boundary = path.get("boundary_evidence", {}) or {}
    nodes = path.get("nodes", []) or []
    source_name = normalize_node_name(source.get("symbol") or source.get("api") or (nodes[0] if nodes else "unknown"))
    sink_name = normalize_node_name(sink.get("symbol") or sink.get("api") or (nodes[-1] if nodes else "unknown"))
    source_cat = _clean_text(source.get("category") or "unknown source", 60)
    sink_cat = _clean_text(sink.get("category") or "unknown sink", 60)
    channel = _clean_text(boundary.get("channel") or path.get("boundary") or "internal")
    leaves = boundary.get("data_leaves_device")
    if leaves is True:
        leaves_text = "data may leave the device"
    elif leaves is False:
        leaves_text = "no confirmed device egress"
    else:
        leaves_text = "device egress unknown"

    source_desc = _clean_text(source.get("description"), 160)
    sink_desc = _clean_text(sink.get("description"), 160)
    confidence = path.get("presentation_confidence") or "low"
    score = path.get("malicious_probability")
    score_text = f"{float(score):.2f}" if isinstance(score, (int, float)) else "n/a"

    summary = (
        f"{source_name} ({source_cat}) reaches {sink_name} ({sink_cat}) via {channel}; "
        f"{leaves_text} (confidence: {confidence}, score: {score_text})."
    )
    return {
        "path_id": path.get("path_id"),
        "short_path": format_short_path(nodes),
        "source": source_name,
        "sink": sink_name,
        "source_category": source_cat,
        "sink_category": sink_cat,
        "channel": channel,
        "data_leaves_device": leaves,
        "presentation_confidence": confidence,
        "malicious_probability": score,
        "source_description": source_desc,
        "sink_description": sink_desc,
        "summary": summary,
    }


def collect_malicious_paths(prediction):
    """Return model-selected malicious paths from a prediction/report."""
    if not isinstance(prediction, dict):
        return []
    paths = prediction.get("malicious_paths")
    if isinstance(paths, list) and paths:
        return [p for p in paths if isinstance(p, dict)]
    # Fallback for path-report style payloads.
    result = []
    for p in prediction.get("paths", []) or []:
        if isinstance(p, dict) and p.get("model_malicious"):
            result.append(p)
    return result


def summarize_sample(analysis, prediction, max_paths=5):
    """Build a deterministic human-readable sample summary."""
    analysis = analysis or {}
    prediction = prediction or {}
    manifest = analysis.get("manifest", {}) or {}
    package = manifest.get("package") or analysis.get("package") or Path(str(analysis.get("input") or "sample")).name
    verdict = prediction.get("verdict") or "unknown"
    probability = prediction.get("probability", prediction.get("malware_probability"))
    prob_text = f"{float(probability):.2%}" if isinstance(probability, (int, float)) else "unknown"
    candidate_count = prediction.get("candidate_path_count", 0)
    malicious_paths = collect_malicious_paths(prediction)
    malicious_count = prediction.get("model_malicious_path_count")
    if malicious_count is None:
        malicious_count = len(malicious_paths)
    # Prefer formula (candidate - malicious). Old reports used a different
    # meaning (candidate - detection), so recompute when counts are available.
    try:
        review_count = max(0, int(candidate_count) - int(malicious_count))
    except Exception:
        review_count = prediction.get("review_candidate_path_count", 0)

    normalized_paths = [normalize_path(p) for p in malicious_paths[:max_paths]]

    if verdict == "malicious":
        headline = f"{package} is assessed as malicious (score {prob_text})."
    elif verdict == "needs_review":
        headline = f"{package} needs review (score {prob_text}); evidence is not strong enough for a confirmed malicious verdict."
    elif verdict == "not_malicious":
        headline = f"{package} is assessed as not malicious (score {prob_text})."
    else:
        headline = f"{package} has verdict {verdict} (score {prob_text})."

    detail = (
        f"Candidate paths: {candidate_count}; model-malicious paths: {malicious_count}; "
        f"review candidate paths: {review_count}."
    )

    if normalized_paths:
        top = normalized_paths[0]
        behavior = (
            f"Top malicious route: {top['short_path']}. "
            f"It suggests {top['source_category']} data may flow to {top['sink_category']} ({top['channel']})."
        )
    elif malicious_count:
        behavior = "Malicious paths were reported, but no path details were available for normalization."
    else:
        behavior = "No model-malicious source-to-sink path was selected."

    lines = [headline, detail, behavior]
    for idx, item in enumerate(normalized_paths, start=1):
        lines.append(f"Malicious path {idx} [{item.get('path_id') or idx}]: {item['short_path']}")
        lines.append(f"  - {item['summary']}")
        if item.get("source_description"):
            lines.append(f"  - Source: {item['source_description']}")
        if item.get("sink_description"):
            lines.append(f"  - Sink: {item['sink_description']}")

    return {
        "sample": package,
        "verdict": verdict,
        "malware_probability": probability,
        "candidate_path_count": candidate_count,
        "model_malicious_path_count": malicious_count,
        "review_candidate_path_count": review_count,
        "headline": headline,
        "summary": " ".join([headline, detail, behavior]),
        "behavior": behavior,
        "malicious_paths": normalized_paths,
        "text": "\n".join(lines),
    }


def _top_categories(paths, key, limit=4):
    counts = {}
    for p in paths or []:
        value = _clean_text((p.get(key) or "unknown"), 60)
        counts[value] = counts.get(value, 0) + 1
    return [name for name, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]]


def _describe_app_behavior(analysis, prediction, normalized_paths):
    """Deterministic plain-language description of what the app appears to do."""
    analysis = analysis or {}
    prediction = prediction or {}
    manifest = analysis.get("manifest", {}) or {}
    package = manifest.get("package") or analysis.get("package") or Path(str(analysis.get("input") or "sample")).name
    components = manifest.get("components", []) or []
    permissions = manifest.get("permissions", []) or analysis.get("permissions", []) or []
    perm_text = ", ".join(sorted(set(map(str, permissions)))[:8]) if permissions else "no permissions captured"

    source_cats = _top_categories(normalized_paths, "source_category")
    sink_cats = _top_categories(normalized_paths, "sink_category")
    channels = _top_categories(normalized_paths, "channel")

    parts = [f"{package} is an Android app analyzed by NativeSpecter."]
    if components:
        parts.append(f"It declares {len(components)} component(s).")
    parts.append(f"Observed permissions/evidence include: {perm_text}.")
    if source_cats or sink_cats:
        parts.append(
            "Based on the selected malicious paths, the app shows behavior involving "
            f"{', '.join(source_cats) if source_cats else 'unknown sources'} leading to "
            f"{', '.join(sink_cats) if sink_cats else 'unknown sinks'}"
            + (f" over {', '.join(channels)}." if channels else ".")
        )
    else:
        parts.append("No model-malicious source-to-sink behavior was selected for this sample.")
    return " ".join(parts)


def build_explanation_prompt(analysis, prediction, max_paths=5):
    """Build a constrained prompt for a human-readable LLM explanation."""
    summary = summarize_sample(analysis or {}, prediction or {}, max_paths=max_paths)
    analysis = analysis or {}
    prediction = prediction or {}
    manifest = analysis.get("manifest", {}) or {}
    permissions = sorted(set((manifest.get("permissions", []) or analysis.get("permissions", []) or [])))
    components = manifest.get("components", []) or []
    normalized = summary.get("malicious_paths", [])
    app_description = _describe_app_behavior(analysis, prediction, normalized)

    evidence = {
        "sample": summary.get("sample"),
        "verdict": prediction.get("verdict"),
        "malware_probability": prediction.get("probability", prediction.get("malware_probability")),
        "candidate_path_count": prediction.get("candidate_path_count", 0),
        "model_malicious_path_count": summary.get("model_malicious_path_count", 0),
        "review_candidate_path_count": summary.get("review_candidate_path_count", 0),
        "path_status": prediction.get("path_status"),
        "analysis_quality": prediction.get("analysis_quality"),
        "permissions": permissions[:20],
        "component_count": len(components),
        "components_preview": components[:10],
        "malicious_paths": [
            {
                "id": p.get("path_id"),
                "route": p.get("short_path"),
                "source_category": p.get("source_category"),
                "sink_category": p.get("sink_category"),
                "channel": p.get("channel"),
                "data_leaves_device": p.get("data_leaves_device"),
                "confidence": p.get("presentation_confidence"),
                "score": p.get("malicious_probability"),
                "why": p.get("summary"),
            }
            for p in normalized
        ],
    }

    return (
        "You are a malware analysis assistant. Use ONLY the evidence below. "
        "Do not invent APIs, permissions, network destinations, or behaviors not present in evidence.\n\n"
        "Task: write a short human-readable explanation for a security analyst. "
        "Do NOT output JSON. Do NOT output a path report/table.\n"
        "Include exactly these sections:\n"
        "1. What the app appears to do: 2-4 sentences describing likely app behavior from evidence.\n"
        "2. Malicious path focus: for each malicious path, explain the route in plain language and why it is risky. "
        "Mention the short route (route -> route2 -> ...) for each path.\n"
        "3. Overall assessment: one sentence with the verdict and main risk.\n\n"
        "If no malicious path is supplied, say that no exact malicious path was localized and explain whether the result is no-path or incomplete.\n\n"
        f"Deterministic app description:\n{app_description}\n\n"
        f"Evidence:\n{json.dumps(evidence, indent=2, ensure_ascii=False)}"
    )


def _clean_model_text(text):
    text = str(text or "").strip()
    # Remove common fenced blocks / role markers.
    text = re.sub(r"^```(?:\w+)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    text = re.sub(r"^(assistant|system|user)\s*:\s*", "", text, flags=re.IGNORECASE)
    return text.strip()


def _json_from_text(text):
    text = str(text).strip()
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else {"explanation": text}
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            try:
                value = json.loads(text[start:end + 1])
                return value if isinstance(value, dict) else {"explanation": text}
            except json.JSONDecodeError:
                pass
    return {"explanation": text}


class QwenExplainer:
    """Lazy-loading local Qwen explainer (small causal LM).

    Default model is Qwen/Qwen3-0.6B. Model weights are loaded only when this
    class is instantiated.
    """

    def __init__(self, model_name="Qwen/Qwen3-0.6B", device="cpu"):
        try:
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as exc:
            raise RuntimeError(
                "Qwen explanations require transformers. "
                "Install with pip install -e '.[explain]'"
            ) from exc
        import torch

        model_path = Path(model_name).expanduser()
        if model_path.exists():
            source = str(model_path)
            local_files_only = True
        else:
            # Heuristic: valid HF ids are usually "namespace/repo" (one slash).
            # Multi-segment non-existent paths like "models/Qwen/Qwen3-0.6B" are
            # almost certainly local path mistakes.
            parts = Path(model_name).parts
            looks_like_hf_id = (
                len(parts) == 2
                and not model_name.startswith((".", "/", "~"))
                and all(parts)
            )
            if not looks_like_hf_id:
                raise RuntimeError(
                    f"Local explanation model path not found: {model_name!r}. "
                    f"Pass an existing local directory (for this workspace: models/Qwen3-0.6B) "
                    f"or a valid Hugging Face model id like 'Qwen/Qwen3-0.6B'."
                )
            source = model_name
            local_files_only = False

        self.device = device
        self.torch = torch
        try:
            self.tokenizer = AutoTokenizer.from_pretrained(
                source, trust_remote_code=True, local_files_only=local_files_only,
            )
            self.model = AutoModelForCausalLM.from_pretrained(
                source,
                trust_remote_code=True,
                local_files_only=local_files_only,
                torch_dtype=torch.float16 if str(device).startswith("cuda") else torch.float32,
            ).to(device)
        except Exception as exc:
            if not model_path.exists():
                raise RuntimeError(
                    f"Could not load explanation model {model_name!r}. "
                    f"If this is a local model, pass an existing path (e.g. models/Qwen3-0.6B). "
                    f"If this is a Hugging Face model id, ensure it is valid and accessible. "
                    f"Original error: {exc}"
                ) from exc
            raise
        self.model.eval()

    def _render_prompt(self, prompt):
        tokenizer = self.tokenizer
        # Prefer chat template when available (Qwen instruct/chat models).
        if hasattr(tokenizer, "apply_chat_template"):
            messages = [
                {
                    "role": "system",
                    "content": (
                        "You are a cautious Android malware analyst. "
                        "Explain what the app appears to do and focus on malicious paths. "
                        "Use only supplied evidence. Never invent behavior. "
                        "Respond in plain human-readable text, not JSON."
                    ),
                },
                {"role": "user", "content": prompt},
            ]
            try:
                return tokenizer.apply_chat_template(
                    messages, tokenize=False, add_generation_prompt=True,
                    enable_thinking=False,
                )
            except TypeError:
                # Older templates may not support enable_thinking.
                try:
                    return tokenizer.apply_chat_template(
                        messages, tokenize=False, add_generation_prompt=True,
                    )
                except Exception:
                    pass
            except Exception:
                pass
        return prompt

    def explain(self, analysis, prediction, max_paths=5, max_new_tokens=320):
        prompt = build_explanation_prompt(analysis, prediction, max_paths=max_paths)
        rendered = self._render_prompt(prompt)
        inputs = self.tokenizer(rendered, return_tensors="pt", truncation=True, max_length=4096).to(self.device)
        with self.torch.no_grad():
            output = self.model.generate(
                **inputs,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                temperature=0.0,
                pad_token_id=getattr(self.tokenizer, "eos_token_id", None),
                eos_token_id=getattr(self.tokenizer, "eos_token_id", None),
            )
        # Decode only generated tokens when possible.
        generated = output[0]
        input_len = inputs["input_ids"].shape[1]
        if generated.shape[0] > input_len:
            generated = generated[input_len:]
        text = _clean_model_text(self.tokenizer.decode(generated, skip_special_tokens=True))
        summary = summarize_sample(analysis, prediction, max_paths=max_paths)

        # If model still emits JSON, extract explanation field; otherwise use plain text.
        explanation = text
        parsed = None
        if text.startswith("{") or '"explanation"' in text:
            parsed = _json_from_text(text)
            if isinstance(parsed, dict) and isinstance(parsed.get("explanation"), str):
                explanation = _clean_model_text(parsed["explanation"])
        if not explanation:
            explanation = summary.get("summary", "")

        result = {
            "verdict": prediction.get("verdict"),
            "explanation": explanation,
            "app_behavior": _describe_app_behavior(analysis or {}, prediction or {}, summary.get("malicious_paths", [])),
            "malicious_path_focus": summary.get("malicious_paths", []),
            "normalized_summary": summary.get("summary"),
            "normalized_malicious_paths": summary.get("malicious_paths", []),
            "deterministic_summary": summary,
        }
        if parsed is not None:
            result["raw_model_json"] = parsed
        else:
            result["raw_model_text"] = text
        return result
