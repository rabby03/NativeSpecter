#!/usr/bin/env python3
"""Detect malicious behavior in an APK or Android app container.

This is the end-to-end inference entry point for the checkpoint produced by
``scripts/train_behavior_model.py``.  APK sets are analyzed as containers;
their split APK members are extracted by NativeSpecter before inference.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Make ``python detect.py`` work when called from outside the repository.
REPOSITORY_ROOT = Path(__file__).resolve().parent
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from nativespecter.analyzer import analyze_apk
from nativespecter.exporters import compact_analysis, write_json
from nativespecter.ml import load_checkpoint, predict_analysis
from nativespecter.pipeline import write_path_report


SUPPORTED_EXTENSIONS = {".apk", ".xapk", ".xpk", ".apks", ".apkm"}


def detect(input_path, model_path="models/behavior_graph.pt", output_dir="detect-results",
           threshold=None, device="cpu", workers=None, max_paths=None,
           full_native=False):
    """Analyze *input_path* and return the model's auditable prediction.

    The analysis report is retained under *output_dir* so the scored paths can
    be inspected after the command completes.
    """
    input_path = Path(input_path).expanduser().resolve()
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if input_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        supported = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise ValueError(f"Unsupported input type {input_path.suffix!r}; use {supported}")

    model_path = Path(model_path).expanduser().resolve()
    if not model_path.is_file():
        raise FileNotFoundError(
            f"Model checkpoint not found: {model_path}. "
            "Train one with scripts/train_behavior_model.py or pass --model."
        )

    output_dir = Path(output_dir).expanduser().resolve()
    raw_analysis, _ = analyze_apk(
        input_path,
        output_dir,
        workers=workers,
        max_paths=max_paths,
        # Keep inference aligned with the trained GNN feature pipeline.
        fast=not full_native,
        write_reports=False,
    )
    # Detection must consume exactly the compact feature representation used
    # during training, including the current URL/IP endpoint feature schema.
    analysis = compact_analysis(raw_analysis)
    analysis_path = output_dir / "modular" / "analysis" / "analysis.json"
    write_json(analysis, analysis_path, compact=True)

    model, encoder, checkpoint = load_checkpoint(model_path, device=device)
    if threshold is None:
        threshold = float((checkpoint.get("detection", {}) or {}).get("threshold", 0.5))
    prediction = predict_analysis(
        model, analysis, encoder, threshold=float(threshold), device=device,
    )
    path_report_path = output_dir / "path-report.json"
    write_path_report(analysis, prediction, path_report_path)
    prediction["input"] = str(input_path)
    prediction["analysis_report"] = str(analysis_path)
    prediction["path_report"] = str(path_report_path)
    prediction["model"] = str(model_path)
    prediction["threshold"] = float(threshold)
    return prediction


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detect malicious behavior in APK, XAPK/XPK, APKS, or APKM files",
    )
    parser.add_argument("input", help="APK or Android app container to inspect")
    parser.add_argument("--model", default="models/behavior_graph.pt",
                        help="trained checkpoint (default: models/behavior_graph.pt)")
    parser.add_argument("--out", default="detect-results",
                        help="directory for the analysis report (default: detect-results)")
    parser.add_argument("--json-out", help="also write the prediction JSON to this file")
    parser.add_argument("--threshold", type=float,
                        help="override the threshold stored in the checkpoint")
    parser.add_argument("--device", default="cpu", help="PyTorch device, e.g. cpu or cuda")
    parser.add_argument("--workers", type=int, default=None,
                        help="parallel native-library workers")
    parser.add_argument("--max-paths", type=int, default=None,
                        help="maximum candidate paths to analyze")
    parser.add_argument("--full-native", action="store_true",
                        help="use Radare2 'aaa' instead of default 'aa; aac'")
    args = parser.parse_args(argv)

    try:
        prediction = detect(
            args.input, model_path=args.model, output_dir=args.out,
            threshold=args.threshold, device=args.device,
            workers=args.workers, max_paths=args.max_paths,
            full_native=args.full_native,
        )
    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        parser.error(str(exc))

    rendered = json.dumps(prediction, indent=2, ensure_ascii=False)

    probability = prediction.get("probability")
    prob_text = f"{probability:.4f}" if isinstance(probability, (int, float)) else "Unknown"

    print("\n========== Android Malware Detection ==========")
    print(f"Application: {Path(args.input).name}")
    print(f"Verdict: {prediction.get('verdict', 'Unknown')}")
    print(f"Malware probability: {prob_text}")
    print(f"Total candidate paths: {prediction.get('candidate_path_count', 0)}")
    print(f"Detection paths: {prediction.get('detection_path_count', 0)}")
    print(f"Review candidate paths: {prediction.get('review_candidate_path_count', 0)}")
    print(f"Model malicious paths: {prediction.get('model_malicious_path_count', 0)}")
    print("================================================")

    if args.json_out:
        destination = Path(args.json_out).expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(rendered + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
