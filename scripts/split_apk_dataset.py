#!/usr/bin/env python3
"""Create a leakage-safe train/validation/test split for Goodware/Malware APKs.

The source dataset in this project uses SHA-256-like APK filenames. Files with
the same content hash in both class directories are treated as label conflicts
and are always excluded. The same content hash cannot cross train/validation/
test or receive contradictory labels.
The source dataset is never modified; the output uses relative symlinks by
default to avoid duplicating many gigabytes of APKs.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import os
import random
import shutil
from pathlib import Path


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
        "--exclude-manifest",
        type=Path,
        action="append",
        default=None,
        help="exclude sample keys already listed in a previous manifest; may be repeated",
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
        help="deprecated; conflicting APK hashes are always excluded",
    )
    return parser.parse_args()


def key_for(path: Path) -> str:
    """Use the APK content hash as the global sample identity."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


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
    excluded_keys: set[str] = set()
    if args.exclude_manifest is not None:
        for manifest in args.exclude_manifest:
            if not manifest.is_file():
                raise SystemExit(f"Exclude manifest does not exist: {manifest}")
            with manifest.open(newline="", encoding="utf-8") as handle:
                for row in csv.DictReader(handle):
                    sample_key = row.get("sample_key")
                    if sample_key:
                        excluded_keys.add(sample_key)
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
        print("Warning: --include-conflicts is deprecated; conflicts will be excluded.")
    samples: dict[str, list[tuple[str, Path]]] = {label: [] for label in labels}
    for key, entries in sorted(by_key.items()):
        if key in conflicts:
            continue
        label, path = entries[0]
        samples[label].append((key, path))
    for label in labels:
        paths = sorted(samples[label], key=lambda row: (row[1].stat().st_size, row[1].name.lower()))
        paths = [row for row in paths if row[0] not in excluded_keys]
        if args.max_per_class is not None:
            paths = paths[:args.max_per_class]
        rng.shuffle(paths)
        train_count, validation_count, test_count = allocate_counts(len(paths))
        boundaries = (("train", train_count), ("validation", validation_count), ("test", test_count))
        offset = 0
        for split, count in boundaries:
            for key, path in paths[offset : offset + count]:
                assignments.append((split, path, label, key))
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
    print("Conflict policy: excluded")
    if args.max_per_class is not None:
        print(f"Smallest APKs retained per label: {args.max_per_class}")
    if args.exclude_manifest is not None:
        print(f"Excluded sample keys from: {', '.join(map(str, args.exclude_manifest))}")
    for label in labels:
        label_assignments = [row for row in assignments if row[2] == label]
        counts = {split: sum(row[0] == split for row in label_assignments) for split in ("train", "validation", "test")}
        print(f"{label}: {counts} (usable={len(label_assignments)})")
    print("Mode:", "move" if args.move else ("copy" if args.copy else "relative symlink"))
    print(f"Manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
