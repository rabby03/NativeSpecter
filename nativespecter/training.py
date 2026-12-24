
"""Leakage-safe behavior-graph training and evaluation utilities."""

from __future__ import annotations

import hashlib
import json
import os
import random
import copy
import shutil
import sys
import time
from pathlib import Path

from .analyzer import analyze_apk
from .ml import (
    AnalysisFeatureEncoder,
    GraphPathClassifier,
    save_checkpoint,
    training_loss,
)
from .training_view import (
    compact_training_analysis as _compact_training_analysis,
)


import torch
cpu_threads = 1

APP_CONTAINER_SUFFIXES = (".apk", ".xapk", ".xpk", ".apks", ".apkm")

BENIGN_DIRECTORY_NAMES = {
    "goodware",
    "benign",
}

MALWARE_DIRECTORY_NAMES = {
    "malware",
    "malicious",
}

ANALYSIS_SCHEMA_VERSION = "0.3"


class _Progress:
    """Dependency-free progress bar with elapsed time and ETA."""

    def __init__(self, label, total):
        self.label = label
        self.total = max(0, total)
        self.current = 0
        self.started = time.monotonic()

    def update(self, detail=""):
        self.current += 1

        elapsed = time.monotonic() - self.started
        rate = self.current / elapsed if elapsed else 0.0
        remaining = (
            (self.total - self.current) / rate
            if rate
            else 0.0
        )

        width = 28
        done = (
            int(width * self.current / self.total)
            if self.total
            else width
        )

        bar = (
            "=" * min(width, done)
            + ">"
            + " " * max(0, width - done - 1)
        )

        suffix = f" {detail}" if detail else ""

        print(
            f"\r[{self.label}] [{bar}] "
            f"{self.current}/{self.total} "
            f"elapsed={elapsed:6.1f}s "
            f"eta={remaining:6.1f}s{suffix}",
            end="",
            file=sys.stderr,
            flush=True,
        )

        if self.current >= self.total:
            print(file=sys.stderr, flush=True)


# ===========================================================================
# Dataset discovery
# ===========================================================================

def _class_directories(root):
    """
    Return recognized class directories and their labels.

    Labels are determined exclusively by directory names.
    """
    root = Path(root).resolve()
    directories = []

    if not root.is_dir():
        return directories

    for directory in sorted(root.iterdir()):
        if not directory.is_dir():
            continue

        name = directory.name.strip().lower()

        if name in BENIGN_DIRECTORY_NAMES:
            directories.append((directory, 0.0, "benign"))

        elif name in MALWARE_DIRECTORY_NAMES:
            directories.append((directory, 1.0, "malicious"))

    return directories


def discover_dataset(root, limit_per_class=None):
    """Discover APK containers from Goodware and Malware directories."""
    root = Path(root).resolve()
    records = []
    counts = {0.0: 0, 1.0: 0}

    for directory, label, class_name in _class_directories(root):
        if (
            limit_per_class is not None
            and counts[label] >= limit_per_class
        ):
            continue

        containers = sorted(
            path
            for path in directory.iterdir()
            if path.is_file()
            and path.suffix.lower() in APP_CONTAINER_SUFFIXES
        )

        for apk in containers:
            if (
                limit_per_class is not None
                and counts[label] >= limit_per_class
            ):
                break

            records.append({
                "path": apk.resolve(),
                "label": label,
                "class_name": class_name,
            })

            counts[label] += 1

    if not records:
        raise FileNotFoundError(
            f"No Goodware/Malware APKs found under {root}"
        )

    return records


def discover_pre_split_dataset(root, limit_per_class=None):
    """Load an existing train/validation/test APK dataset layout."""
    root = Path(root).resolve()

    split_aliases = {
        "train": ("train",),
        "validation": ("validation", "val"),
        "test": ("test",),
    }

    result = {}

    for split, aliases in split_aliases.items():
        split_root = next(
            (
                root / alias
                for alias in aliases
                if (root / alias).is_dir()
            ),
            None,
        )

        if split_root is None:
            raise FileNotFoundError(
                "Pre-split dataset must contain train, validation "
                f"(or val), and test under {root}"
            )

        result[split] = discover_dataset(
            split_root,
            limit_per_class=limit_per_class,
        )

    if not any(result.values()):
        raise FileNotFoundError(
            f"No APKs found in pre-split dataset {root}"
        )

    return result


# ===========================================================================
# Cached analysis dataset discovery
# ===========================================================================

def _extracted_label(value):
    """
    Retained for compatibility with callers that use label conversion.

    Dataset discovery below deliberately does not use JSON labels.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if float(value) in (0.0, 1.0):
            return float(value)

    value = str(value or "").strip().lower()

    if value in {
        "benign",
        "goodware",
        "clean",
        "0",
        "false",
    }:
        return 0.0

    if value in {
        "malicious",
        "malware",
        "1",
        "true",
    }:
        return 1.0

    return None


def _discover_extracted_from_class_directory(
    directory,
    label,
    class_name,
    limit_per_class=None,
):
    """
    Recursively discover analysis reports under one class directory.

    Example supported layout:

        Goodware/
            app/
                sss/
                    ss/
                        analysis.json or analysis.json.gz
    """
    records = []

    reports = []
    report_candidates = set(directory.rglob("analysis.json"))
    report_candidates.update(directory.rglob("analysis.json.gz"))
    report_candidates.update(directory.rglob("training.json"))
    seen_report_dirs = set()
    for report in sorted(report_candidates):
        report_dir = report.parent
        if report_dir in seen_report_dirs:
            continue
        training_report = report_dir / "training.json"
        preferred = (
            training_report
            if training_report.is_file()
            else report
        )
        if preferred.is_file():
            reports.append(preferred)
            seen_report_dirs.add(report_dir)

    for report in reports:
        if (
            limit_per_class is not None
            and len(records) >= limit_per_class
        ):
            break

        if not report.is_file():
            continue

        # Do not parse large reports during discovery. They are validated
        # later, one at a time, by load_extracted_analyses().
        records.append({
            "analysis_path": report.resolve(),
            "label": label,
            "class_name": class_name,
        })

    return records


def _discover_extracted_from_unlabeled_directory(
    directory,
    limit_per_class=None,
):
    """Discover split-only analysis caches that have no class directories.

    Newer caches use ``<split>/<class>/<digest>/...`` and are handled by
    :func:`_discover_extracted_from_class_directory`.  Older caches used
    ``<split>/<digest>/...``; for those the label is read from the persisted
    analysis metadata.
    """
    records = []
    counts = {0.0: 0, 1.0: 0}
    reports = []
    seen_directories = set()

    for report in sorted(directory.rglob("modular/analysis/*.json")):
        if report.name not in {"analysis.json", "training.json"}:
            continue

        sample_directory = report.parents[2]

        if sample_directory in seen_directories:
            continue

        if (
            report.name == "training.json"
            and (report.parent / "analysis.json").is_file()
        ):
            continue

        seen_directories.add(sample_directory)
        reports.append(report)

    for report in reports:
        if (
            limit_per_class is not None
            and counts[0.0] >= limit_per_class
            and counts[1.0] >= limit_per_class
        ):
            break

        if not report.is_file():
            continue

        try:
            with report.open("r", encoding="utf-8") as file:
                analysis = json.load(file)

        except (OSError, UnicodeError, json.JSONDecodeError):
            continue

        if not isinstance(analysis, dict):
            continue

        label = _extracted_label(analysis.get("sample_label"))

        if label is None:
            label = _extracted_label(analysis.get("dataset_class"))

        if label is None:
            label = _extracted_label(analysis.get("label"))

        if label is None:
            continue

        if (
            limit_per_class is not None
            and counts[label] >= limit_per_class
        ):
            continue

        records.append({
            "analysis_path": report.resolve(),
            "label": label,
            "class_name": "malicious" if label >= 0.5 else "benign",
        })

        counts[label] += 1

    return records


def discover_extracted_dataset(root, limit_per_class=None):
    """
    Discover cached analysis reports recursively.

    Labels are assigned using the parent class directory:

        Goodware/.../analysis.json -> 0
        Benign/.../analysis.json   -> 0
        Malware/.../analysis.json  -> 1
        Malicious/.../analysis.json -> 1

    Split-only caches without class directories fall back to the label stored
    in each analysis.  JSON sample_label, label, and sample_class are ignored
    when a recognized class directory is present.
    """
    root = Path(root).resolve()

    records = []

    for directory, label, class_name in _class_directories(root):
        class_records = _discover_extracted_from_class_directory(
            directory,
            label,
            class_name,
            limit_per_class=limit_per_class,
        )

        records.extend(class_records)

    if not records:
        records = _discover_extracted_from_unlabeled_directory(
            root,
            limit_per_class=limit_per_class,
        )

    if not records:
        raise FileNotFoundError(
            "No analysis.json files found inside recognized "
            f"Goodware/Benign or Malware/Malicious directories under {root}"
        )

    return records


def discover_pre_split_extracted_dataset(
    root,
    limit_per_class=None,
):
    """Discover cached analysis reports in pre-existing splits."""
    root = Path(root).resolve()

    split_aliases = {
        "train": ("train",),
        "validation": ("validation", "val"),
        "test": ("test",),
    }

    result = {}

    for split, aliases in split_aliases.items():
        split_root = next(
            (
                root / alias
                for alias in aliases
                if (root / alias).is_dir()
            ),
            None,
        )

        if split_root is None:
            raise FileNotFoundError(
                "Extracted dataset must contain train, validation "
                f"(or val), and test under {root}"
            )

        result[split] = discover_extracted_dataset(
            split_root,
            limit_per_class=limit_per_class,
        )

    return result


def _looks_like_analysis_dataset(root):
    """
    Return True when a directory tree contains extracted analysis reports.

    This allows training directly from an analyses directory (for example
    ``analyses/<split>/<class>/<digest>/modular/analysis/analysis.json``)
    even when the original APK files are unavailable.
    """
    root = Path(root)

    if not root.is_dir():
        return False

    for split in ("train", "validation", "test"):
        split_root = root / split

        if not split_root.is_dir():
            continue

        for filename in ("analysis.json", "training.json"):
            if next(split_root.rglob(filename), None) is not None:
                return True

    for filename in ("analysis.json", "training.json"):
        if next(root.rglob(filename), None) is not None:
            return True

    return False


# ===========================================================================
# Dataset splitting
# ===========================================================================

def split_dataset(
    records,
    seed=1337,
    train_fraction=0.70,
    validation_fraction=0.15,
):
    """
    Split samples, never individual paths or graph nodes.

    Each analysis.json remains one indivisible training sample.
    """
    grouped = {
        0.0: [],
        1.0: [],
    }

    for record in records:
        grouped[float(record["label"])].append(record)

    result = {
        "train": [],
        "validation": [],
        "test": [],
    }

    rng = random.Random(seed)

    for label, items in grouped.items():
        items = list(items)
        rng.shuffle(items)

        train_end = int(len(items) * train_fraction)

        validation_end = (
            train_end
            + int(len(items) * validation_fraction)
        )

        result["train"].extend(items[:train_end])

        result["validation"].extend(
            items[train_end:validation_end]
        )

        result["test"].extend(
            items[validation_end:]
        )

    for values in result.values():
        values.sort(
            key=lambda item: str(
                item.get(
                    "path",
                    item.get("analysis_path", ""),
                )
            )
        )

    return result


# ===========================================================================
# Canonical analysis cache
# ===========================================================================

def _record_digest(record):
    """Return the stable SHA-256 identity of a dataset APK."""
    apk_path = Path(record["path"]).resolve()

    return hashlib.sha256(
        str(apk_path).encode("utf-8")
    ).hexdigest()


def _record_class_name(record):
    """Return the canonical lowercase class directory name for a record."""
    value = str(record.get("class_name") or "").strip().lower()

    if value in MALWARE_DIRECTORY_NAMES:
        return "malicious"

    if value in BENIGN_DIRECTORY_NAMES:
        return "benign"

    try:
        label = float(record.get("label") or 0.0)
    except (TypeError, ValueError):
        label = 0.0

    return "malicious" if label >= 0.5 else "benign"


def _analysis_path(cache_root, split, record):
    """
    Return the preferred analysis cache location.

    Analyses are partitioned by split and class so train, validation, and test
    caches remain separate and the on-disk layout matches the standalone
    analyzer report layout::

        analyses/<split>/<class>/<sha256>/modular/analysis/training.json
    """
    return (
        Path(cache_root)
        / "analyses"
        / split
        / _record_class_name(record)
        / _record_digest(record)
        / "modular"
        / "analysis"
        / "analysis.json"
    )


def _training_path(cache_root, split, record):
    """Return the compact report path used by the training cache.

    Training never needs the forensic ``analysis.json`` report.  Keeping the
    filename distinct also prevents report viewers from trying to open a
    compact training payload as if it were a canonical analysis.
    """
    return _analysis_path(cache_root, split, record).with_name("training.json")


def _legacy_analysis_path(cache_root, record):
    """
    Return the old flat analysis cache location.

    Older NativeSpecter versions stored every analysis directly below
    ``analyses/<digest>`` without train/validation/test folders.
    """
    return (
        Path(cache_root)
        / "analyses"
        / _record_digest(record)
        / "modular"
        / "analysis"
        / "training.json"
    )


def _legacy_split_analysis_path(cache_root, split, record):
    """Return the short-digest split cache layout used by earlier versions."""
    digest = _record_digest(record)[:16]

    return (
        Path(cache_root)
        / "analyses"
        / split
        / _record_class_name(record)
        / digest
        / "modular"
        / "analysis"
        / "analysis.json"
    )


def _analysis_candidates(cache_root, split, record):
    """Yield every known on-disk location for one cached analysis report."""
    root = Path(cache_root) / "analyses"
    digest = _record_digest(record)
    short_digest = digest[:16]
    class_name = _record_class_name(record)

    locations = (
        # Preferred split/class layout written by this version.
        root / split / class_name / digest,
        root / split / class_name / short_digest,
        # Split-only compact layout written by previous versions.
        root / split / digest,
        # Flat legacy layout.
        root / digest,
    )

    for directory in locations:
        for filename in ("analysis.json", "training.json"):
            yield directory / "modular" / "analysis" / filename


def _promote_legacy_analysis(legacy_report, target_report):
    """
    Move a legacy analysis into the split-aware cache layout.

    Promotion is best-effort. If the directory cannot be moved or copied, the
    legacy report is still returned so existing caches remain usable.
    """
    legacy_dir = legacy_report.parents[2]
    target_dir = target_report.parents[2]

    try:
        if target_dir.exists():
            target_report.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(legacy_report, target_report)
        else:
            target_dir.parent.mkdir(parents=True, exist_ok=True)
            legacy_dir.rename(target_dir)

            promoted_source = target_dir / legacy_report.relative_to(legacy_dir)

            if (
                promoted_source.is_file()
                and promoted_source != target_report
                and not target_report.is_file()
            ):
                promoted_source.rename(target_report)

    except OSError:
        if target_report.is_file():
            return target_report

        return legacy_report

    return target_report if target_report.is_file() else legacy_report


def _existing_analysis_report(cache_root, split, record):
    """
    Return a reusable analysis path, preferring the split/class layout.

    The preferred layout is
    ``analyses/<split>/<class>/<sha256>/modular/analysis/training.json``.
    Split-only, short-digest, and flat legacy caches are reused and promoted
    into that layout when possible.
    """
    target = _training_path(cache_root, split, record)

    if target.is_file():
        return target

    for candidate in _analysis_candidates(cache_root, split, record):
        if candidate.is_file():
            return _promote_legacy_analysis(candidate, target)

    # A dataset should not repeat an APK across splits, but reuse an existing
    # split cache if an older split manifest placed the sample elsewhere.
    for other_split in ("train", "validation", "test"):
        if other_split == split:
            continue

        for candidate in _analysis_candidates(
            cache_root,
            other_split,
            record,
        ):
            if candidate.is_file():
                return candidate

    return target


def _record_name(record):
    """Return a stable short name for a dataset record."""
    if "path" in record:
        return Path(record["path"]).name

    if "analysis_path" in record:
        return Path(record["analysis_path"]).name

    return "analysis"


def _sample_name(analysis):
    """Return a short sample name for either a loaded analysis or file ref."""
    if isinstance(analysis, dict) and analysis.get("analysis_path"):
        return Path(str(analysis["analysis_path"])).parent.parent.parent.name

    value = (
        analysis.get("dataset_path")
        or analysis.get("input")
        or "unknown APK"
    )
    return Path(str(value)).name or str(value)


def _analysis_reference(report, record):
    """Keep only lightweight metadata; never retain the parsed JSON object."""
    return {
        "analysis_path": str(Path(report).resolve()),
        "label": float(record["label"]),
        "class_name": str(record.get("class_name") or (
            "malicious" if float(record["label"]) >= 0.5 else "benign"
        )),
        "dataset_path": str(record.get("path") or record.get("analysis_path") or report),
    }


def _load_analysis_reference(reference):
    """Load, validate, label, and compact exactly one APK analysis."""
    report = Path(reference["analysis_path"])
    analysis = json.loads(report.read_text(encoding="utf-8"))
    if not _is_reusable_analysis(analysis):
        raise ValueError(
            f"{report}: unsupported analysis schema; expected "
            f"{ANALYSIS_SCHEMA_VERSION} with behavior_subgraph and candidate_graph"
        )
    record = {
        "label": float(reference["label"]),
        "class_name": reference["class_name"],
        "analysis_path": reference.get("dataset_path", str(report)),
    }
    analysis = _attach_dataset_metadata(analysis, record)
    _validate_training_features(analysis, report.name)
    return _compact_training_analysis(analysis)


def _iter_loaded_analyses(references):
    """Stream one parsed analysis at a time (used when fitting vocabularies)."""
    for reference in references:
        yield _load_analysis_reference(reference)


def _is_reusable_analysis(analysis):
    """
    Validate the canonical NativeSpecter analysis.json format.

    This checks the schema used by the current v0.3 analysis output.
    """
    if not isinstance(analysis, dict):
        return False

    if analysis.get("schema_version") != ANALYSIS_SCHEMA_VERSION:
        return False

    if not isinstance(analysis.get("behavior_subgraph"), dict):
        return False

    if not isinstance(analysis.get("candidate_graph"), dict):
        return False

    if not isinstance(analysis.get("candidate_paths"), list):
        return False

    if not isinstance(analysis.get("findings"), list):
        return False

    return True


def _attach_dataset_metadata(analysis, record):
    """
    Attach training labels without changing the original analysis fields.

    The label is assigned from the dataset directory, not from the
    analysis.json sample_label.
    """
    # The dataset directory label is authoritative, including when a cached
    # training.json contains a missing or stale sample label.
    analysis["sample_label"] = float(record["label"])
    analysis["training_sample"] = True
    analysis["dataset_class"] = record["class_name"]

    if "path" in record:
        analysis["dataset_path"] = str(record["path"])

    elif "analysis_path" in record:
        analysis["dataset_path"] = str(record["analysis_path"])

    return analysis


def _validate_training_features(analysis, sample_name):
    """
    Check the required graph and additional feature fields.

    Permissions and components are allowed to be empty, but their
    original values are retained in the analysis dictionary.
    """
    if not isinstance(analysis.get("behavior_subgraph"), dict):
        raise ValueError(
            f"{sample_name}: missing or invalid behavior_subgraph"
        )

    if not isinstance(analysis.get("candidate_graph"), dict):
        raise ValueError(
            f"{sample_name}: missing or invalid candidate_graph"
        )

    if not isinstance(analysis.get("permissions", []), (list, dict)):
        raise ValueError(
            f"{sample_name}: permissions must be a list or dictionary"
        )

    if not isinstance(analysis.get("components", []), (list, dict)):
        raise ValueError(
            f"{sample_name}: components must be a list or dictionary"
        )


def _delete_record_apk(record, split, reason):
    """
    Delete one dataset APK after its fate in this run is settled.

    Returns True only when a file was actually removed. A failed removal
    (e.g. permission error) is logged and reported as False; it must never
    abort training. Records without an APK ``path`` (extracted-report
    datasets) are never touched.
    """
    path = record.get("path") if isinstance(record, dict) else None
    if not path:
        return False
    apk_path = Path(path)
    try:
        if not apk_path.is_file():
            return False
        size = apk_path.stat().st_size
        apk_path.unlink()
    except OSError as exc:
        print(
            f"[analysis {split}] could not delete {_record_name(record)}: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return False
    print(
        f"[analysis {split}] deleted APK {_record_name(record)} "
        f"({size / (1024 * 1024):.1f} MiB freed; {reason})",
        file=sys.stderr,
        flush=True,
    )
    return True


def prepare_analyses(
    records,
    split,
    cache_root,
    workers=None,
    max_paths=None,
    delete_apks=False,
    taint_enabled=False,
):
    """
    Prepare analysis records for model training.

    Completed cached analyses are reused, preferring the split/class layout::

        analyses/<split>/<class>/<sha256>/modular/analysis/training.json

    Missing or incompatible reports are analyzed again.

    Training writes only the compact training view to ``training.json`` in
    that layout. The standalone analyzer
    remains responsible for producing complete canonical reports.

    When ``delete_apks`` is true, each APK container is deleted (irreversibly)
    as soon as its outcome is settled: after a cached ``training.json`` is
    verified reusable, after a fresh ``training.json`` has been written, or
    after analysis fails for any reason (including bad/corrupt ZIP files).
    The persisted ``training.json`` is the reusable artifact afterwards.
    """
    analyses = []
    deleted_apks = 0

    total = len(records)
    progress = _Progress(f"analysis {split}", total)

    for record in records:
        target = _training_path(
            cache_root,
            split,
            record,
        )

        report = _existing_analysis_report(
            cache_root,
            split,
            record,
        )

        # analyze_apk() receives the directory that contains
        # modular/analysis/training.json. Reports are disabled here so the
        # analyzer does not emit the large canonical analysis.json.
        out = target.parents[2]

        if report.is_file():
            try:
                analysis = json.loads(
                    report.read_text(encoding="utf-8")
                )

            except (OSError, UnicodeError, json.JSONDecodeError):
                analysis = None

            if _is_reusable_analysis(analysis) and (
                not taint_enabled or analysis.get("taint_enabled") is True
            ):
                analysis = _attach_dataset_metadata(
                    analysis,
                    record,
                )

                try:
                    _validate_training_features(
                        analysis,
                        _record_name(record),
                    )

                except ValueError as exc:
                    print(
                        f"[analysis {split}] invalid cached report: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )

                else:
                    analyses.append(_analysis_reference(report, record))

                    if delete_apks and _delete_record_apk(
                        record,
                        split,
                        "already processed; cached training.json reused",
                    ):
                        deleted_apks += 1

                    progress.update(
                        f"reused {_record_name(record)}"
                    )

                    continue

        print(
            f"[analysis {split}] analyzing APK: "
            f"{_record_name(record)}",
            file=sys.stderr,
            flush=True,
        )

        try:
            # Keep the existing analyzer interface.
            # No Ghidra, Radare2, or fast-mode arguments.
            analysis, _ = analyze_apk(
                record["path"],
                out,
                workers=workers,
                max_paths=max_paths,
                sample_label=record["label"],
                write_reports=False,
                # Per-item caches (DEX/graph/extraction) only serve
                # re-analysis of this same APK; drop them on success
                # instead of accumulating GBs across the dataset.  The
                # training.json written below is the reusable artifact.
                cleanup_cache=True,
                taint_enabled=taint_enabled,
            )

            if not isinstance(analysis, dict):
                raise TypeError(
                    "analyze_apk() did not return an analysis dictionary"
                )

            if not _is_reusable_analysis(analysis):
                raise ValueError(
                    "Analyzer returned an incompatible analysis.json "
                    f"(expected schema {ANALYSIS_SCHEMA_VERSION} with "
                    "behavior_subgraph and candidate_graph)"
                )

            analysis = _attach_dataset_metadata(
                analysis,
                record,
            )

            _validate_training_features(
                analysis,
                _record_name(record),
            )

            # Save only the compact training report. Do not write the large
            # canonical analysis.json during model training.
            training_view = _compact_training_analysis(analysis)
            target.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            target.write_text(
                json.dumps(
                    training_view,
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            analyses.append(_analysis_reference(target, record))

            if delete_apks and _delete_record_apk(
                record,
                split,
                "already processed; training.json written",
            ):
                deleted_apks += 1

            progress.update(
                f"analyzed {_record_name(record)}"
            )

        except Exception as exc:
            print(
                f"[analysis {split}] skipped "
                f"{_record_name(record)}: "
                f"{type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )

            if delete_apks and _delete_record_apk(
                record,
                split,
                f"analysis failed: {type(exc).__name__}: {exc}",
            ):
                deleted_apks += 1

            progress.update(
                f"skipped {_record_name(record)}"
            )

    if delete_apks:
        print(
            f"[analysis {split}] deleted {deleted_apks} APK(s) "
            f"out of {total} record(s)",
            file=sys.stderr,
            flush=True,
        )

    return analyses


# ===========================================================================
# Loading already extracted analysis.json files
# ===========================================================================

def load_extracted_analyses(records):
    """
    Load existing analysis.json files without re-running analysis.

    Folder-derived labels override any labels stored in JSON.
    The canonical files are read intact, then reduced to the in-memory fields
    consumed by the feature encoder.
    """
    analyses = []

    progress = _Progress(
        "load extracted",
        len(records),
    )

    for record in records:
        report = Path(record["analysis_path"])

        try:
            analysis = json.loads(
                report.read_text(encoding="utf-8")
            )

            if not isinstance(analysis, dict):
                raise ValueError(
                    "analysis.json root must be a JSON object"
                )

            if not _is_reusable_analysis(analysis):
                raise ValueError(
                    "Unsupported analysis.json format. "
                    f"Expected schema {ANALYSIS_SCHEMA_VERSION} "
                    "with behavior_subgraph and candidate_graph."
                )

            analysis = _attach_dataset_metadata(
                analysis,
                record,
            )

            _validate_training_features(
                analysis,
                report.name,
            )

            analyses.append(_analysis_reference(report, record))

            progress.update(report.parent.parent.parent.name)

        except Exception as exc:
            print(
                f"[load extracted] skipped {report}: "
                f"{type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )

            progress.update(f"skipped {report.name}")

    return analyses


# ===========================================================================
# Evaluation metrics
# ===========================================================================

def _metrics(rows, threshold):
    tp = tn = fp = fn = 0

    for label, probability in rows:
        predicted = probability >= threshold

        if label and predicted:
            tp += 1

        elif not label and not predicted:
            tn += 1

        elif predicted:
            fp += 1

        else:
            fn += 1

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    specificity = tn / max(1, tn + fp)

    balanced = (recall + specificity) / 2

    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "balanced_accuracy": balanced,
    }


def select_threshold(rows):
    candidates = sorted(
        {
            0.05 + index * 0.01
            for index in range(91)
        }
        | {
            float(probability)
            for _, probability in rows
        }
    )

    return (
        max(
            candidates,
            key=lambda threshold: (
                _metrics(
                    rows,
                    threshold,
                )["balanced_accuracy"],
                _metrics(
                    rows,
                    threshold,
                )["recall"],
                -abs(threshold - 0.5),
            ),
        )
        if rows
        else 0.5
    )


# ===========================================================================
# Training
# ===========================================================================

def train_behavior_model(
    dataset,
    output,
    epochs=20,
    seed=1337,
    hidden_size=128,
    graph_layers=3,
    workers=None,
    max_paths=None,
    device="cpu",
    limit_per_class=None,
    resume=None,
    extracted=False,
    xaidroid=False,
    delete_apks=False,
    taint_enabled=False,
):
    torch.set_num_threads(cpu_threads)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        # PyTorch only permits setting inter-op threads before parallel work.
        pass

    torch.manual_seed(seed)
    random.seed(seed)
    path_loss_weight = 2.0 if xaidroid else 1.0
    dataset = Path(dataset).resolve()

    # -------------------------------------------------------------------
    # Discover dataset and assign labels.
    # -------------------------------------------------------------------
    if not extracted:
        if _looks_like_analysis_dataset(dataset):
            extracted = True
        else:
            has_train = (dataset / "train").is_dir()
            has_test = (dataset / "test").is_dir()
            if has_train and has_test:
                splits = discover_pre_split_dataset(
                    dataset, limit_per_class=limit_per_class,
                )
            else:
                records = discover_dataset(
                    dataset, limit_per_class=limit_per_class,
                )
                splits = split_dataset(records, seed=seed)

    if extracted:
        has_train = (dataset / "train").is_dir()
        has_test = (dataset / "test").is_dir()
        if has_train and has_test:
            splits = discover_pre_split_extracted_dataset(
                dataset, limit_per_class=limit_per_class,
            )
        else:
            records = discover_extracted_dataset(
                dataset, limit_per_class=limit_per_class,
            )
            splits = split_dataset(records, seed=seed)

    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)

    # -------------------------------------------------------------------
    # Resume checkpoint.
    # -------------------------------------------------------------------
    resume_checkpoint = None
    model = None
    encoder = None
    if resume:
        from .ml import load_checkpoint
        model, encoder, resume_checkpoint = load_checkpoint(
            resume, device=device,
        )
        start_epoch = int(resume_checkpoint.get("epoch") or 0)
        if start_epoch > epochs:
            raise ValueError(
                f"Checkpoint is at epoch {start_epoch}, but --epochs is {epochs}. "
                "Set --epochs to a larger total epoch count."
            )
    else:
        start_epoch = 0

    # -------------------------------------------------------------------
    # Prepare references, not parsed JSON dictionaries.
    # -------------------------------------------------------------------
    if extracted:
        prepared = {
            name: load_extracted_analyses(items)
            for name, items in splits.items()
        }
    else:
        prepared = {
            name: prepare_analyses(
                items, name, output.parent,
                workers=workers, max_paths=max_paths,
                delete_apks=delete_apks,
                taint_enabled=taint_enabled,
            )
            for name, items in splits.items()
        }

    for split_name, items in prepared.items():
        if not items:
            raise ValueError(
                f"No usable analysis samples in the {split_name} split. "
                "Check dataset folders and analysis.json files."
            )

    train_labels = {float(item["label"]) for item in prepared["train"]}
    if not {0.0, 1.0}.issubset(train_labels):
        raise ValueError(
            "Training split must contain both benign and malicious samples. "
            "Check the class folders and split sizes."
        )

    # -------------------------------------------------------------------
    # Fit categorical vocabularies by streaming train JSON one APK at a time.
    # No complete split of parsed JSON or encoded tensors is held in RAM.
    # -------------------------------------------------------------------
    if not resume:
        fit_progress = _Progress("fit encoder", len(prepared["train"]))

        def _training_analyses():
            for reference in prepared["train"]:
                analysis = _load_analysis_reference(reference)
                fit_progress.update(_sample_name(reference))
                yield analysis

        encoder = AnalysisFeatureEncoder().fit(_training_analyses())
        model = GraphPathClassifier(
            encoder,
            hidden_size=hidden_size,
            graph_layers=graph_layers,
        ).to(device)

    # -------------------------------------------------------------------
    # Optimizer. foreach reduces Python/operator overhead for AdamW updates.
    # -------------------------------------------------------------------
    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=2e-4,
        weight_decay=1e-4,
        foreach=True,
    )
    if resume_checkpoint and resume_checkpoint.get("optimizer_state_dict"):
        optimizer.load_state_dict(resume_checkpoint["optimizer_state_dict"])

    positive_count = sum(float(item["label"]) >= 0.5 for item in prepared["train"])
    negative_count = len(prepared["train"]) - positive_count
    positive_weight = negative_count / max(1.0, positive_count)

    best_state = {
        key: value.detach().cpu().clone()
        for key, value in model.state_dict().items()
    }
    best_optimizer_state = copy.deepcopy(optimizer.state_dict())
    best_score = float("-inf")
    best_threshold = float(
        (resume_checkpoint.get("detection", {}) or {}).get("threshold", 0.5)
        if resume_checkpoint else 0.5
    )
    history = []

    # -------------------------------------------------------------------
    # Training: load + encode + update + release one APK at a time.
    # -------------------------------------------------------------------
    for epoch in range(start_epoch, epochs):
        model.train()
        order = list(prepared["train"])
        random.Random(seed + epoch).shuffle(order)
        losses = []
        progress = _Progress(f"epoch {epoch + 1}/{epochs}", len(order))

        for reference in order:
            analysis = _load_analysis_reference(reference)
            encoded = encoder.encode(analysis)

            optimizer.zero_grad(set_to_none=True)
            outputs = model(encoded)
            loss = training_loss(
                outputs,
                encoded,
                graph_pos_weight=positive_weight,
                path_pos_weight=positive_weight,
                path_weight=path_loss_weight,
            )
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            optimizer.step()

            losses.append(float(loss.detach().cpu()))
            progress.update(_sample_name(reference))

            # Explicitly release this APK's graph, path tensors, and autograd
            # graph before loading the next report.
            del analysis, encoded, outputs, loss

        # ----------------------------------------------------------------
        # Validation: only the final APK probability is required here.
        # Avoid the expensive explanation/path-evidence construction in
        # predict_analysis(), which is intended for inference/reporting.
        # ----------------------------------------------------------------
        model.eval()
        validation_rows = []
        progress = _Progress("validation", len(prepared["validation"]))
        with torch.no_grad():
            for reference in prepared["validation"]:
                analysis = _load_analysis_reference(reference)
                encoded = encoder.encode(analysis)
                outputs = model(encoded)
                probability = float(torch.sigmoid(outputs["final_logits"]).item())
                validation_rows.append((float(reference["label"]), probability))
                progress.update(_sample_name(reference))
                del analysis, encoded, outputs

        threshold = select_threshold(validation_rows)
        metrics = _metrics(validation_rows, threshold)
        epoch_result = {
            "epoch": epoch + 1,
            "loss": sum(losses) / max(1, len(losses)),
            "threshold": threshold,
            **metrics,
        }
        history.append(epoch_result)
        print(
            f"[epoch] {epoch + 1}/{epochs} "
            f"loss={epoch_result['loss']:.4f} "
            f"val_balanced_accuracy={metrics['balanced_accuracy']:.4f} "
            f"val_threshold={threshold:.2f} "
            f"torch_threads={cpu_threads}",
            file=sys.stderr,
            flush=True,
        )

        if metrics["balanced_accuracy"] > best_score:
            best_score = metrics["balanced_accuracy"]
            best_threshold = threshold
            best_state = {
                key: value.detach().cpu().clone()
                for key, value in model.state_dict().items()
            }
            best_optimizer_state = copy.deepcopy(optimizer.state_dict())

        save_checkpoint(
            output,
            model,
            encoder,
            optimizer=optimizer,
            epoch=epoch + 1,
            metadata={
                "threshold": best_threshold,
                "architecture": "behavior_subgraph_candidate_graph",
                "analysis_backend": "androguard_plus_capstone",
                "analysis_mode": "full_static",
                "training_mode": "xaidroid" if xaidroid else "standard",
                "analysis_schema_version": ANALYSIS_SCHEMA_VERSION,
                "training_inputs": [
                    "behavior_subgraph", "candidate_graph",
                    "permissions", "components",
                ],
            },
        )

    # -------------------------------------------------------------------
    # Restore best validation model.
    # -------------------------------------------------------------------
    if best_state is not None:
        model.load_state_dict(best_state)
        optimizer.load_state_dict(best_optimizer_state)

    # -------------------------------------------------------------------
    # Final test evaluation, also streamed one APK at a time.
    # -------------------------------------------------------------------
    test_rows = []
    model.eval()
    progress = _Progress("test", len(prepared["test"]))
    with torch.no_grad():
        for reference in prepared["test"]:
            analysis = _load_analysis_reference(reference)
            encoded = encoder.encode(analysis)
            outputs = model(encoded)
            probability = float(torch.sigmoid(outputs["final_logits"]).item())
            test_rows.append((float(reference["label"]), probability))
            progress.update(_sample_name(reference))
            del analysis, encoded, outputs

    test_metrics = _metrics(test_rows, best_threshold)

    # -------------------------------------------------------------------
    # Metadata.
    # -------------------------------------------------------------------
    metadata = {
        "seed": seed,
        "dataset": str(dataset),
        "start_epoch": start_epoch,
        "end_epoch": epochs,
        "resumed_from": str(Path(resume).resolve()) if resume else None,
        "counts": {name: len(items) for name, items in splits.items()},
        "usable_analysis_counts": {
            name: len(items) for name, items in prepared.items()
        },
        "class_counts": {
            name: {
                "benign": sum(float(item["label"]) == 0.0 for item in items),
                "malicious": sum(float(item["label"]) == 1.0 for item in items),
            }
            for name, items in splits.items()
        },
        "analysis_schema_version": ANALYSIS_SCHEMA_VERSION,
        "training_inputs": [
            "behavior_subgraph", "candidate_graph",
            "permissions", "components",
        ],
        "preserved_analysis_fields": [
            "behavior_subgraph", "candidate_graph", "permissions",
            "components", "static_features", "static_flow", "jni",
            "findings", "candidate_paths", "detection_paths",
            "unified_graph", "source_sink_graph", "advanced_static",
        ],
        "threshold": best_threshold,
        "validation_balanced_accuracy": best_score,
        "test_metrics": test_metrics,
        "history": history,
        "architecture": "behavior_subgraph_candidate_graph",
        "analysis_backend": "androguard_plus_capstone",
        "analysis_mode": "full_static",
        "training_mode": "xaidroid" if xaidroid else "standard",
        "path_loss_weight": path_loss_weight,
        "class_weight": positive_weight,
        "memory_mode": "stream_one_apk_json_and_encoding",
        "delete_apks": bool(delete_apks) and not extracted,
        "cpu_threads": cpu_threads,
    }

    save_checkpoint(
        output,
        model,
        encoder,
        optimizer=optimizer,
        epoch=epochs,
        metadata={
            "threshold": best_threshold,
            "architecture": metadata["architecture"],
            "analysis_backend": metadata["analysis_backend"],
            "analysis_mode": metadata["analysis_mode"],
            "training_mode": metadata["training_mode"],
            "path_loss_weight": metadata["path_loss_weight"],
            "analysis_schema_version": ANALYSIS_SCHEMA_VERSION,
            "training_inputs": metadata["training_inputs"],
        },
    )

    metadata_path = output.with_suffix(output.suffix + ".json")
    metadata_path.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return metadata
