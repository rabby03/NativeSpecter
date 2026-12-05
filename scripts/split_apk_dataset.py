#!/usr/bin/env python3
"""Create a leakage-safe train/validation/test split for Goodware/Malware APKs.

The source dataset in this project uses SHA-256-like APK filenames. Files with
the same key in both class directories are treated as label conflicts and are
excluded by default. Use ``--include-conflicts`` to retain every file; matching
hashes are kept in the same split so the same APK cannot cross train/test.
The source dataset is never modified; the output uses relative symlinks by
default to avoid duplicating many gigabytes of APKs.
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import re
import shutil
from pathlib import Path


HASH_NAME = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("dataset"))
    parser.add_argument("--output", type=Path, default=Path("dataset_split"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--max-per-class",
        type=int,
        default=None,
        help="keep only the smallest usable APKs per label before splitting",
    )
    parser.add_argument(
        "--copy",
        action="store_true",
        help="copy APKs instead of creating relative symlinks",
    )
    parser.add_argument(
        "--move",
        action="store_true",
        help="move APKs into the split; removes them from the source dataset",
    )
    parser.add_argument(
        "--include-conflicts",
        action="store_true",
        help="retain APK hashes present in both labels; keep each hash in one split",
    )
    return parser.parse_args()


def key_for(path: Path) -> str:
    """Use the dataset's hash filename as the global sample identity."""
    stem = path.stem.lower()
    return stem if HASH_NAME.fullmatch(stem) else str(path.resolve())


def allocate_counts(size: int) -> tuple[int, int, int]:
    """Allocate approximately 80/10/10, keeping all splits populated when possible."""
    if size < 3:
        train = max(1, size - 1)
        return train, 0, size - train

    # Small classes need a minimum validation and test example. For larger
    # classes, largest-remainder allocation stays close to 80/10/10.
    raw = [size * 0.8, size * 0.1, size * 0.1]
    counts = [int(value) for value in raw]
    remainder = size - sum(counts)
    order = sorted(range(3), key=lambda index: raw[index] - counts[index], reverse=True)
    for index in order[:remainder]:
        counts[index] += 1

    for index in (1, 2):
        if counts[index] == 0:
            donor = 0 if counts[0] > 1 else max((i for i in (1, 2) if counts[i] > 1), key=lambda i: counts[i])
            counts[donor] -= 1
            counts[index] = 1
    return tuple(counts)  # type: ignore[return-value]


def main() -> int:
    args = parse_args()
    source = args.source.resolve()
    output = args.output.resolve()
    labels = ("Goodware", "Malware")

    if not source.is_dir():
        raise SystemExit(f"Source directory does not exist: {source}")
    if args.max_per_class is not None and args.max_per_class < 1:
        raise SystemExit("--max-per-class must be at least 1")
    if output.exists():
        raise SystemExit(f"Output already exists; choose another path: {output}")
    if args.copy and args.move:
        raise SystemExit("Choose only one of --copy or --move")

    by_key: dict[str, list[tuple[str, Path]]] = {}
    for label in labels:
        class_dir = source / label
        if not class_dir.is_dir():
            raise SystemExit(f"Missing class directory: {class_dir}")
        for path in sorted(class_dir.glob("*.apk")):
            by_key.setdefault(key_for(path), []).append((label, path))

    rng = random.Random(args.seed)
    assignments: list[tuple[str, Path, str, str]] = []
    conflicts = {key for key, entries in by_key.items() if {label for label, _ in entries} == set(labels)}
    if args.include_conflicts:
        selected = {label: [] for label in labels}
        for entries in by_key.values():
            for label, path in entries:
                selected[label].append((label, path))
        if args.max_per_class is not None:
            for label in labels:
                selected[label].sort(key=lambda row: (row[1].stat().st_size, row[1].name.lower()))
                selected[label] = selected[label][:args.max_per_class]
        selected_keys = {key_for(path) for entries in selected.values() for _, path in entries}
        groups = []
        for key in sorted(selected_keys):
            group = [(label, path) for label, path in sum(selected.values(), []) if key_for(path) == key]
            if group:
                groups.append((key, group))
        rng.shuffle(groups)
        targets = {label: dict(zip(("train", "validation", "test"), allocate_counts(len(selected[label])))) for label in labels}
        current = {label: {split: 0 for split in ("train", "validation", "test")} for label in labels}
        for key, group in groups:
            split = max(
                ("train", "validation", "test"),
                key=lambda candidate: sum(
                    max(0, targets[label][candidate] - current[label][candidate])
                    for label, _ in group
                ),
            )
            for label, path in group:
                assignments.append((split, path, label, key))
                current[label][split] += 1
    else:
        samples: dict[str, list[Path]] = {label: [] for label in labels}
        for key, entries in sorted(by_key.items()):
            if key in conflicts:
                continue
            label, path = entries[0]
            samples[label].append(path)
        for label in labels:
            paths = sorted(samples[label], key=lambda path: (path.stat().st_size, path.name.lower()))
            if args.max_per_class is not None:
                paths = paths[:args.max_per_class]
            rng.shuffle(paths)
            train_count, validation_count, test_count = allocate_counts(len(paths))
            boundaries = (("train", train_count), ("validation", validation_count), ("test", test_count))
            offset = 0
            for split, count in boundaries:
                for path in paths[offset : offset + count]:
                    assignments.append((split, path, label, key_for(path)))
                offset += count

    for split, path, label, key in assignments:
        destination_dir = output / split / label
        destination_dir.mkdir(parents=True, exist_ok=True)
        destination = destination_dir / path.name
        if args.move:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(path), str(destination))
        elif args.copy:
            destination.write_bytes(path.read_bytes())
        else:
            destination.symlink_to(os.path.relpath(path, destination_dir))

    manifest_path = output / "manifest.csv"
    with manifest_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(("split", "label", "sample_key", "source"))
        for split, path, label, key in sorted(assignments, key=lambda row: (row[0], row[2], row[3])):
            writer.writerow((split, label, key, str(path.relative_to(source))))

    print(f"Source: {source}")
    print(f"Output: {output}")
    print(f"Conflicting sample keys: {len(conflicts)}")
    print("Conflict policy:", "included, grouped into one split" if args.include_conflicts else "excluded")
    if args.max_per_class is not None:
        print(f"Smallest APKs retained per label: {args.max_per_class}")
    for label in labels:
        label_assignments = [row for row in assignments if row[2] == label]
        counts = {split: sum(row[0] == split for row in label_assignments) for split in ("train", "validation", "test")}
        print(f"{label}: {counts} (usable={len(label_assignments)})")
    print("Mode:", "move" if args.move else ("copy" if args.copy else "relative symlink"))
    print(f"Manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
