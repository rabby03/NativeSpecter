#!/usr/bin/env python3
"""Analyze one APK and classify it with a trained NativeSpecter model.

Example:
    python scripts/detect_pipeline.py sample.apk --model .nativespecter/model.pt
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nativespecter.analyzer import analyze_apk
from nativespecter.explain import normalize_path
from nativespecter.ml import load_checkpoint, load_analysis, predict_analysis
from nativespecter.pipeline import write_path_report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="APK to detect")
    parser.add_argument("--model", type=Path, default=Path(".nativespecter/model.pt"))
    parser.add_argument("--out", type=Path, default=Path("detector-output"))
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--device", default="cpu")
    parser.add_argument(
        "--max-paths", type=int, default=None,
        help="maximum candidate paths; default: unlimited",
    )
    parser.add_argument("--path-cutoff", type=int, default=None)
    parser.add_argument("--workers", type=int, default=None)
    parser.add_argument(
        "--max-print-paths", type=int, default=None,
        help="maximum malicious routes to print; default: print all",
    )
    args = parser.parse_args()

    if not args.apk.is_file():
        raise SystemExit(f"APK does not exist: {args.apk}")
    if not args.model.is_file():
        raise SystemExit(f"Model does not exist: {args.model}. Train it first.")
    args.out.mkdir(parents=True, exist_ok=True)

    _, analysis_path = analyze_apk(
        args.apk, args.out / "analysis",
        workers=args.workers, max_paths=args.max_paths,
        path_cutoff=args.path_cutoff,
    )
    analysis = load_analysis(analysis_path)
    model, encoder, _ = load_checkpoint(args.model, device=args.device)
    prediction = predict_analysis(
        model, analysis, encoder, threshold=args.threshold, device=args.device,
    )
    prediction_path = args.out / "prediction.json"
    prediction_path.write_text(json.dumps(prediction, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report_path = args.out / "path-report.json"
    report = write_path_report(analysis, prediction, report_path)

    print(f"APK: {args.apk.resolve()}")
    print(f"Verdict: {prediction['verdict']} ({prediction['probability']:.4f})")
    print(f"Candidate paths: {prediction['candidate_path_count']}")
    print(f"Model-selected malicious paths: {len(prediction['malicious_paths'])}")
    malicious_paths = prediction.get("malicious_paths", [])
    if args.max_print_paths is not None:
        malicious_paths = malicious_paths[:max(0, args.max_print_paths)]
    print("\nMalicious routes:")
    if not malicious_paths:
        print("  (none selected by the model)")
    else:
        for index, path in enumerate(malicious_paths, start=1):
            readable = normalize_path(path)
            print(f"  {index}. {readable['short_path']}")
            print(
                f"     Source: {readable['source']} ({readable['source_category']})"
            )
            print(
                f"     Sink: {readable['sink']} ({readable['sink_category']})"
            )
            print(
                f"     Reason: {readable['channel']}; "
                f"{readable['data_leaves_device']!s} "
                f"(probability: {readable['malicious_probability']!s}, "
                f"confidence: {readable['presentation_confidence']})"
            )
    print(f"Prediction: {prediction_path}")
    print(f"Path report: {report_path} ({len(report['paths'])} paths)")


if __name__ == "__main__":
    main()
