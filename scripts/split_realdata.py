#!/usr/bin/env python3
"""Create a deterministic, stratified train/validation/test APK split.

The default split is deliberately fixed-size: 200 benign and 200 malware APKs
for training, plus 10 of each class for validation and test.  Every source APK
is assigned to at most one split.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
from pathlib import Path


SPLITS = ("train", "validation", "test")
CLASSES = ("Goodware", "Malware")
APP_CONTAINER_SUFFIXES = (".apk", ".xapk", ".xpk", ".apks", ".apkm")


def _counts(train_per_class=200, validation_per_class=10,
            test_per_class=10):
    return {"train": train_per_class, "validation": validation_per_class,
            "test": test_per_class}


def split_dataset(source, destination, seed=1337, copy_files=False,
                  train_per_class=200, validation_per_class=10,
                  test_per_class=10, exclude_roots=()):
    source = Path(source).resolve()
    destination = Path(destination).resolve()
    if destination.exists() and any(destination.iterdir()):
        raise FileExistsError(f"Destination is not empty: {destination}")

    rng = random.Random(seed)
    requested = _counts(train_per_class, validation_per_class,
                        test_per_class)
    excluded_names = {
        path.name
        for root in (Path(item).resolve() for item in exclude_roots)
        if root.exists()
        for path in root.rglob("*")
        if path.is_file() and path.suffix.lower() in APP_CONTAINER_SUFFIXES
    }
    summary = {"source": str(source), "destination": str(destination),
               "seed": seed, "mode": "copy" if copy_files else "hardlink",
               "requested_per_class": requested,
               "excluded_roots": [str(Path(item).resolve()) for item in exclude_roots],
               "excluded_files": len(excluded_names), "counts": {}}

    for class_name in CLASSES:
        files = sorted((path for path in (source / class_name).iterdir()
                        if path.is_file() and path.name not in excluded_names),
                       key=lambda path: path.name)
        rng.shuffle(files)
        required = sum(requested.values())
        if len(files) < required:
            raise ValueError(
                f"{class_name} has {len(files)} files, but the requested split "
                f"needs {required} ({requested})."
            )
        counts = dict(requested)
        summary["counts"][class_name] = counts
        offset = 0
        for split_name in SPLITS:
            selected = files[offset:offset + counts[split_name]]
            offset += counts[split_name]
            target_dir = destination / split_name / class_name
            target_dir.mkdir(parents=True, exist_ok=True)
            for item in selected:
                target = target_dir / item.name
                if copy_files:
                    shutil.copy2(item, target)
                else:
                    os.link(item, target)

    summary["total"] = {
        split_name: sum(summary["counts"][class_name][split_name]
                        for class_name in CLASSES)
        for split_name in SPLITS
    }
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "split_manifest.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default="dataset")
    parser.add_argument("--destination", default="dataset/split")
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--train-per-class", type=int, default=200)
    parser.add_argument("--validation-per-class", type=int, default=10)
    parser.add_argument("--test-per-class", type=int, default=10)
    parser.add_argument("--exclude", dest="exclude_roots", action="append", default=[],
                        help="previous split/dataset root(s) whose APK names must not be reused")
    parser.add_argument("--copy", action="store_true",
                        help="copy APKs instead of creating space-saving hard links")
    args = parser.parse_args()
    print(json.dumps(split_dataset(args.source, args.destination,
                                   seed=args.seed, copy_files=args.copy,
                                   train_per_class=args.train_per_class,
                                   validation_per_class=args.validation_per_class,
                                   test_per_class=args.test_per_class,
                                   exclude_roots=args.exclude_roots), indent=2))


if __name__ == "__main__":
    main()
