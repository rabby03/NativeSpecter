
#!/usr/bin/env python3
"""Train the behavior-subgraph model without APK/report leakage.

Native analysis uses the default full Capstone-based analysis pipeline.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nativespecter.training import train_behavior_model


def main():
    parser = argparse.ArgumentParser(
        description="Train the NativeSpecter behavior-subgraph model"
    )

    parser.add_argument(
        "--dataset",
        default="dataset",
        help="Dataset root or pre-split root (train/validation/test)",
    )
    parser.add_argument(
        "--output",
        default="models/behavior_graph.pt",
        help="Output model checkpoint",
    )
    parser.add_argument(
        "--epochs",
        type=int,
        default=20,
        help="Total target epochs; when resuming, must exceed checkpoint epoch",
    )
    parser.add_argument(
        "--resume",
        metavar="CHECKPOINT",
        help="Resume training from a saved checkpoint",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=1337,
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Number of parallel APK-analysis workers",
    )
    parser.add_argument(
        "--max-paths",
        type=int,
        default=None,
        help="Optional maximum candidate paths per APK (default: unlimited)",
    )
    parser.add_argument(
        "--taint-enabled",
        action="store_true",
        help="Filter training source/sink paths using taint-flow edges",
    )
    parser.add_argument(
        "--limit-per-class",
        type=int,
        default=None,
        help="Optional maximum samples per class",
    )
    parser.add_argument(
        "--device",
        default="cpu",
        help="Training device, e.g. cpu or cuda",
    )
    parser.add_argument(
        "--extracted",
        action="store_true",
        help=(
            "Train directly from labeled analysis.json files without APK "
            "analysis (auto-detected when the dataset has no APK containers)"
        ),
    )
    parser.add_argument(
        "--xaidroid",
        action="store_true",
        help=(
            "Use XAIDroid-inspired graph attention training: optimize APK "
            "malware classification together with malicious-path detection"
        ),
    )
    parser.add_argument(
        "--delete-apks",
        action="store_true",
        help=(
            "Irreversibly delete each APK container as soon as it is settled "
            "in this run: after its training.json is reused/written, or after "
            "analysis fails for any reason (including bad/corrupt ZIP files)"
        ),
    )

    args = parser.parse_args()

    metadata = train_behavior_model(
        args.dataset,
        args.output,
        epochs=args.epochs,
        seed=args.seed,
        workers=args.workers,
        max_paths=args.max_paths,
        device=args.device,
        limit_per_class=args.limit_per_class,
        resume=args.resume,
        extracted=args.extracted,
        xaidroid=args.xaidroid,
        delete_apks=args.delete_apks,
        taint_enabled=args.taint_enabled,
    )

    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
