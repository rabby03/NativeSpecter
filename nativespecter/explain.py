"""Evidence-grounded Flan-T5 explanation adapter.

The detector decides the APK/path verdict.  This module only formats that
decision and the NativeSpecter evidence for Flan-T5, then returns structured
text for downstream consumers.  It never asks the language model to discover
or alter graph paths.
"""

import json


def build_explanation_prompt(analysis, prediction, max_paths=5):
    """Build a constrained prompt from an analysis and detector prediction."""
    manifest = analysis.get("manifest", {}) or {}
    permissions = manifest.get("permissions", []) or analysis.get("permissions", []) or []
    paths = prediction.get("malicious_paths", [])[:max_paths]
    path_lines = []
    for index, path in enumerate(paths, start=1):
        source = path.get("source", {}) or {}
        sink = path.get("sink", {}) or {}
        flow = path.get("data_flow", {}) or {}
        boundary = path.get("boundary_evidence", {}) or {}
        path_lines.append({
            "rank": index,
            "path_id": path.get("path_id"),
            "score": path.get("malicious_probability"),
            "route": path.get("nodes", []),
            "source_api": source.get("api"),
            "source_category": source.get("category"),
            "sink_api": sink.get("api"),
            "sink_category": sink.get("category"),
            "boundary": path.get("boundary"),
            "channel": boundary.get("channel"),
            "data_leaves_app": boundary.get("data_leaves_app"),
            "flow_status": flow.get("flow_status"),
            "proof_level": flow.get("proof_level"),
            "unresolved_reasons": flow.get("unresolved_reasons", []),
        })
    evidence = {
        "apk_verdict": prediction.get("verdict"),
        "apk_probability": prediction.get("probability"),
        "graph_probability": prediction.get("graph_malware_probability"),
        "candidate_path_count": prediction.get("candidate_path_count", 0),
        "path_status": prediction.get("path_status"),
        "analysis_quality": prediction.get("analysis_quality"),
        "permissions": sorted(set(permissions)),
        "source_count": (analysis.get("statistics", {}) or {}).get("source_count"),
        "sink_count": (analysis.get("statistics", {}) or {}).get("sink_count"),
        "malicious_paths": path_lines,
    }
    return (
        "Explain the malware-analysis result using only the supplied evidence. "
        "Do not invent APIs, functions, permissions, paths, or runtime behavior. "
        "If no malicious path is supplied, say that no exact malicious path was "
        "localized and explain whether the result is no-path or incomplete. "
        "Return valid JSON with keys: verdict, behavior, explanation, evidence.\n\n"
        f"EVIDENCE:\n{json.dumps(evidence, indent=2, ensure_ascii=False)}"
    )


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


class FlanT5Explainer:
    """Lazy-loading Flan-T5 inference wrapper.

    Model weights are intentionally not downloaded during package import or
    static analysis.  Install the optional ``explain`` extra before use.
    """

    def __init__(self, model_name="google/flan-t5-base", device="cpu"):
        try:
            from transformers import AutoModelForSeq2SeqLM, AutoTokenizer
        except ImportError as exc:
            raise RuntimeError(
                "Flan-T5 explanations require transformers and sentencepiece. "
                "Install with pip install -e '.[explain]'"
            ) from exc
        self.device = device
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModelForSeq2SeqLM.from_pretrained(model_name).to(device)
        self.model.eval()

    def explain(self, analysis, prediction, max_paths=5, max_new_tokens=256):
        import torch

        prompt = build_explanation_prompt(analysis, prediction, max_paths=max_paths)
        inputs = self.tokenizer(
            prompt, return_tensors="pt", truncation=True, max_length=4096,
        ).to(self.device)
        with torch.no_grad():
            output = self.model.generate(
                **inputs, max_new_tokens=max_new_tokens,
                do_sample=False, num_beams=4,
            )
        text = self.tokenizer.decode(output[0], skip_special_tokens=True)
        result = _json_from_text(text)
        result.setdefault("verdict", prediction.get("verdict"))
        result.setdefault("evidence", [
            path.get("nodes", []) for path in prediction.get("malicious_paths", [])[:max_paths]
        ])
        return result
