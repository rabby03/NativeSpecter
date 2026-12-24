#!/usr/bin/env python3
"""Build analysis features, train, and evaluate the NativeSpecter model.

The default dataset is ``dataset/{Goodware,Malware}``. If the supplied dataset
has ``train/validation/test`` directories, those splits are used instead.
Analysis JSON is cached, so interrupted runs can be resumed.

Example:
    python scripts/train_pipeline.py
    python scripts/train_pipeline.py --limit-per-class 3 --epochs 10
    python scripts/train_pipeline.py --dataset analyses --no-apk
    python scripts/train_pipeline.py --resume research-run/model.pt --epochs 5
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import random
import signal
import sys
from pathlib import Path

import torch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from nativespecter.analyzer import analyze_apk
from nativespecter.ml import (
    AnalysisFeatureEncoder,
    GraphPathClassifier,
    load_analysis,
    load_checkpoint,
    predict_analysis,
    save_checkpoint,
    training_loss,
)


def label_dir(root):
    for name in ("Malware", "malware", "Malicious", "malicious"):
        if (root / name).is_dir():
            malware = root / name
            break
    else:
        raise SystemExit(f"Missing Malware directory under {root}")
    for name in ("Goodware", "Benign", "goodware", "benign"):
        if (root / name).is_dir():
            return {"malicious": malware, "benign": root / name}
    raise SystemExit(f"Missing Goodware/Benign directory under {root}")


def samples_for(root, limit):
    result = []
    for label, directory in label_dir(root).items():
        paths = sorted(directory.glob("*.apk"), key=lambda path: (path.stat().st_size, path.name))
        if limit:
            paths = paths[:limit]
        result.extend((label, path) for path in paths)
    return result


def safe_split_items(dataset):
    """Return split items after rejecting duplicate or conflicting APK hashes.

    Existing split directories may have been produced by an older splitter.
    Validate content hashes here as a second line of defense so the trainer
    cannot learn contradictory labels or evaluate an APK seen in training.
    """
    locations = {}
    for split in ("train", "validation", "test"):
        split_root = dataset / split
        for label, apk in samples_for(split_root, None):
            key = apk_hash(apk)
            locations.setdefault(key, []).append((split, label, apk))

    invalid = {
        key for key, entries in locations.items()
        if len({split for split, _label, _apk in entries}) > 1
        or len({label for _split, label, _apk in entries}) > 1
    }
    selected = {split: [] for split in ("train", "validation", "test")}
    seen = set()
    for key in sorted(locations):
        if key in invalid or key in seen:
            continue
        split, label, apk = locations[key][0]
        selected[split].append((label, apk))
        seen.add(key)
    if invalid:
        print(
            f"[skip] rejected {len(invalid)} duplicate/conflicting APK hashes from existing splits",
            file=sys.stderr,
        )
    return selected


def apk_hash(apk):
    """Return the APK content hash, independent of its filename."""
    digest = hashlib.sha256()
    with apk.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def record_skip(log_dir, category, apk, label):
    record_hash(log_dir, category, apk_hash(apk), label)


def record_hash(log_dir, category, value, label):
    label_name = "goodware" if label == "benign" else "malware"
    names = {
        "zero_candidate": f"{label_name}-zero-candidate-hashes.txt",
        "timeout": f"{label_name}-timeouted-hashes.txt",
        "failure": f"{label_name}-fail-hashes.txt",
    }
    path = log_dir / names[category]
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = set(path.read_text(encoding="utf-8").splitlines()) if path.exists() else set()
    if value not in existing:
        with path.open("a", encoding="utf-8") as stream:
            stream.write(value + "\n")


CACHED_CLASS_LABELS = {
    "benign": "benign",
    "goodware": "benign",
    "malicious": "malicious",
    "malware": "malicious",
}


def _cached_label(value):
    """Normalize cached analysis labels to benign/malicious."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return "malicious" if float(value) >= 0.5 else "benign"
    return CACHED_CLASS_LABELS.get(str(value or "").strip().lower())


def cached_split_records(analysis_root, split, limit):
    """Load completed split analyses when the source APKs are unavailable.

    Supports both the preferred ``<split>/<class>/<digest>/modular/analysis``
    layout and the split-only ``<split>/<digest>/modular/analysis`` layout.
    ``analysis.json`` is preferred over ``training.json`` when both exist.
    """
    records = []
    analysis_root = Path(analysis_root)
    split_root = analysis_root / split
    if not split_root.is_dir():
        return records

    counts = {"benign": 0, "malicious": 0}
    seen_directories = set()

    for path in sorted(split_root.rglob("modular/analysis/*.json")):
        if path.name not in {"analysis.json", "training.json"}:
            continue

        directory = path.parents[2]

        if directory in seen_directories:
            continue

        if (
            path.name == "training.json"
            and (path.parent / "analysis.json").is_file()
        ):
            continue

        seen_directories.add(directory)

        relative = path.relative_to(split_root).parts
        label = (
            CACHED_CLASS_LABELS.get(relative[0].strip().lower())
            if relative
            else None
        )

        try:
            analysis = load_analysis(path)
        except (OSError, ValueError) as exc:
            print(
                f"[skip] cached analysis {path}: {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )
            continue

        if not isinstance(analysis, dict):
            print(f"[skip] cached analysis {path}: not a JSON object", file=sys.stderr)
            continue

        if label is None:
            label = _cached_label(
                analysis.get("dataset_class")
                or analysis.get("sample_label")
            )

        if label is None:
            print(
                f"[skip] cached analysis {path}: unknown class", file=sys.stderr,
            )
            continue

        if limit and counts[label] >= limit:
            continue

        analysis["sample_label"] = label
        candidate_count = analysis.get("statistics", {}).get("candidate_path_count")
        if candidate_count is None:
            candidate_count = len(analysis.get("candidate_paths", []) or [])
        if candidate_count == 0:
            source_stem = Path(analysis.get("input", "")).stem.lower()
            if len(source_stem) == 64 and all(char in "0123456789abcdef" for char in source_stem):
                record_hash(analysis_root.parent, "zero_candidate", source_stem, label)
            print(f"[keep] cached zero candidate paths: {path}")
        records.append(analysis)
        counts[label] += 1

    return records


def has_analysis_reports(root):
    """Return True when a directory contains cached split analysis reports."""
    root = Path(root)
    for split in ("train", "validation", "test"):
        split_root = root / split
        if not split_root.is_dir():
            continue
        for name in ("analysis.json", "training.json"):
            if next(split_root.rglob(f"modular/analysis/{name}"), None) is not None:
                return True
    return False


def _run_analysis_with_timeout(apk, destination, label, max_paths, path_cutoff, timeout, workers, taint_enabled=False):
    if timeout <= 0:
        return analyze_apk(
            apk, destination, sample_label=label,
            max_paths=max_paths, path_cutoff=path_cutoff, workers=workers,
            cleanup_cache=True,
            taint_enabled=taint_enabled,
        )

    def alarm_handler(_signum, _frame):
        raise TimeoutError(f"analysis exceeded {timeout} seconds")

    previous = signal.signal(signal.SIGALRM, alarm_handler)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        return analyze_apk(
            apk, destination, sample_label=label,
            max_paths=max_paths, path_cutoff=path_cutoff, workers=workers,
            cleanup_cache=True,
            taint_enabled=taint_enabled,
        )
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def prepare_split(source, split, analysis_root, limit, max_paths, path_cutoff, ghidra,
                  selected=None, timeout=0, workers=8, no_apk=False,
                  taint_enabled=False):
    if no_apk:
        cached = cached_split_records(analysis_root, split, limit)
        if cached:
            print(f"[cache] using {len(cached)} previously processed {split} analyses")
        else:
            print(
                f"[cache] no cached {split} analyses under {Path(analysis_root) / split}",
                file=sys.stderr,
            )
        return cached

    records = []
    items = selected if selected is not None else samples_for(source, limit)
    if selected is None and not items:
        cached = cached_split_records(analysis_root, split, limit)
        if cached:
            print(f"[cache] using {len(cached)} previously processed {split} analyses")
            return cached
    log_dir = analysis_root.parent
    for label, apk in items:
        destination = analysis_root / split / label / apk.stem
        analysis_path = destination / "modular" / "analysis" / "analysis.json"
        cache_meta_path = destination / "pipeline-cache.json"
        try:
            source_stat = apk.stat()
            digest = hashlib.sha256()
            with apk.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            fingerprint = {
                "source_path": str(apk.resolve()),
                "size": source_stat.st_size,
                "mtime_ns": source_stat.st_mtime_ns,
                "sha256": digest.hexdigest(),
                "taint_enabled": bool(taint_enabled),
            }
            cached = None
            if analysis_path.is_file() and cache_meta_path.is_file():
                try:
                    cached = json.loads(cache_meta_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    cached = None
            cache_current = cached == fingerprint
            if not cache_current:
                if analysis_path.is_file():
                    print(f"[refresh] stale analysis: {apk}")
                _, analysis_path = _run_analysis_with_timeout(
                    apk, destination, label, max_paths, path_cutoff, timeout,
                    workers, taint_enabled=taint_enabled,
                )
                cache_meta_path.write_text(json.dumps(fingerprint, indent=2) + "\n", encoding="utf-8")
            analysis = load_analysis(analysis_path)
            analysis["sample_label"] = label
            candidate_count = analysis.get("statistics", {}).get("candidate_path_count")
            if candidate_count is None:
                candidate_count = len(analysis.get("candidate_paths", []) or [])
            if candidate_count == 0:
                record_skip(log_dir, "zero_candidate", apk, label)
                # Keep the analysis as a graph-level labeled example even
                # when no source-to-sink route was found. The hash remains
                # recorded above for audit/review and later enrichment.
                print(f"[keep] zero candidate paths ({label}): {apk}")
            records.append(analysis)
        except TimeoutError as exc:
            record_skip(log_dir, "timeout", apk, label)
            print(f"[skip] timeout: {apk}: {exc}", file=sys.stderr)
        except Exception as exc:  # keep a large dataset moving past bad APKs
            record_skip(log_dir, "failure", apk, label)
            print(f"[skip] {apk}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return records


def cached_training_replay(analysis_dir, exclude_inputs):
    """Load previous cached training analyses for continual-learning replay."""
    replay = []
    seen = set(exclude_inputs)
    train_root = Path(analysis_dir) / "train"
    if not train_root.is_dir():
        return replay

    for path in sorted(train_root.rglob("modular/analysis/analysis.json")):
        try:
            analysis = load_analysis(path)
        except (OSError, ValueError):
            continue
        identity = analysis.get("input") or str(path)
        relative = path.relative_to(train_root).parts
        label = (
            CACHED_CLASS_LABELS.get(relative[0].strip().lower())
            if relative
            else None
        )
        if label is None:
            label = _cached_label(
                analysis.get("dataset_class")
                or analysis.get("sample_label")
            )
        if identity in seen or label not in {"benign", "malicious"}:
            continue
        analysis["sample_label"] = label
        replay.append(analysis)
        seen.add(identity)
    return replay


def classification_metrics(rows, threshold):
    confusion = {"true_positive": 0, "true_negative": 0, "false_positive": 0, "false_negative": 0}
    for row in rows:
        actual = row["actual"]
        predicted = int(row["probability"] >= threshold)
        key = ("true_" if actual == predicted else "false_") + ("positive" if predicted else "negative")
        confusion[key] += 1
    tp, tn = confusion["true_positive"], confusion["true_negative"]
    fp, fn = confusion["false_positive"], confusion["false_negative"]
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    specificity = tn / max(1, tn + fp)
    f1 = 2 * precision * recall / max(1e-12, precision + recall)
    total = sum(confusion.values())
    return {
        **confusion,
        "count": total,
        "accuracy": (tp + tn) / max(1, total),
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "f1": f1,
        "balanced_accuracy": (recall + specificity) / 2,
        "threshold": threshold,
    }


def print_metrics(name, metrics):
    """Print the complete evaluation matrix in a stable, readable format."""
    print(
        f"{name}: count={metrics['count']} accuracy={metrics['accuracy']:.4f} "
        f"precision={metrics['precision']:.4f} recall={metrics['recall']:.4f} "
        f"f1={metrics['f1']:.4f} specificity={metrics['specificity']:.4f} "
        f"balanced_accuracy={metrics['balanced_accuracy']:.4f} "
        f"tp={metrics['true_positive']} tn={metrics['true_negative']} "
        f"fp={metrics['false_positive']} fn={metrics['false_negative']} "
        f"threshold={metrics['threshold']:.2f}"
    )


def evaluate(model, encoder, analyses, threshold, device):
    rows = []
    for analysis in analyses:
        actual = 1 if analysis.get("sample_label") == "malicious" else 0
        prediction = predict_analysis(model, analysis, encoder, threshold=0.0, device=device)
        rows.append({
            "input": prediction.get("input"),
            "actual": actual,
            "probability": prediction["probability"],
            "prediction": prediction,
        })
    return classification_metrics(rows, threshold), rows


def choose_threshold(rows):
    """Select a threshold using validation data only."""
    candidates = [round(value, 2) for value in [0.10 + i * 0.05 for i in range(17)]]
    return max(
        candidates,
        key=lambda threshold: (
            classification_metrics(rows, threshold)["f1"],
            classification_metrics(rows, threshold)["balanced_accuracy"],
            -abs(threshold - 0.5),
        ),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("dataset"))
    parser.add_argument("--output-dir", type=Path, default=Path(".nativespecter"))
    parser.add_argument("--analysis-dir", type=Path, default=None)
    parser.add_argument(
        "--epochs", "--epoch", dest="epochs", type=int, default=10,
        help="number of epochs to run; --epoch is an alias",
    )
    parser.add_argument("--learning-rate", type=float, default=2e-4)
    parser.add_argument("--hidden-size", type=int, default=64)
    parser.add_argument("--graph-layers", type=int, default=2)
    parser.add_argument("--limit-per-class", type=int, default=None)
    parser.add_argument(
        "--no-apk", action="store_true",
        help=(
            "reuse cached analyses without processing APKs; point --dataset "
            "(or --analysis-dir) at a split analyses tree"
        ),
    )
    parser.add_argument(
        "--max-paths", type=int, default=None,
        help="maximum candidate paths per analysis; default: unlimited",
    )
    parser.add_argument("--path-cutoff", type=int, default=None)
    parser.add_argument(
        "--taint-enabled", action="store_true",
        help="Filter training source/sink paths using taint-flow edges",
    )
    parser.add_argument(
        "--sample-timeout", type=float, default=180,
        help="maximum seconds per APK analysis (default: 180); 0 disables timeout",
    )
    parser.add_argument(
        "--analysis-workers", type=int, default=8,
        help="native-library workers used while analyzing each APK",
    )
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument(
        "--patience", type=int, default=3, help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--min-delta", type=float, default=1e-4, help=argparse.SUPPRESS,
    )
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--device", default="cpu")
    parser.add_argument(
        "--resume", type=Path, default=None,
        help="resume/continue from an existing model checkpoint; --epochs is additional epochs",
    )
    parser.add_argument(
        "--no-replay", action="store_true",
        help="disable replay of cached previous training analyses during continual learning",
    )
    args = parser.parse_args()
    if args.epochs < 1:
        raise SystemExit("--epochs/--epoch must be at least 1")
    if args.analysis_workers < 1:
        raise SystemExit("--analysis-workers must be at least 1")
    random.seed(args.seed)
    torch.manual_seed(args.seed)

    dataset = args.dataset.resolve()
    if not dataset.is_dir():
        raise SystemExit(f"Dataset does not exist: {dataset}")
    has_splits = (dataset / "train").is_dir()
    train_root = dataset / "train" if has_splits else dataset
    if args.analysis_dir is not None:
        analysis_dir = args.analysis_dir.resolve()
    elif args.no_apk and has_analysis_reports(dataset):
        # Training directly from an analyses tree without the original APKs.
        analysis_dir = dataset
    else:
        analysis_dir = (args.output_dir / "analyses").resolve()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if not args.resume:
        for filename in (
            "goodware-zero-candidate-hashes.txt",
            "goodware-timeouted-hashes.txt",
            "goodware-fail-hashes.txt",
            "malware-zero-candidate-hashes.txt",
            "malware-timeouted-hashes.txt",
            "malware-fail-hashes.txt",
        ):
            (args.output_dir / filename).write_text("", encoding="utf-8")
    if args.no_apk:
        # All samples come from cached analyses; no APK inventory is needed.
        train_items, validation_items, test_items = [], [], []
    elif has_splits:
        safe_items = safe_split_items(dataset)
        train_items = safe_items["train"]
        validation_items = safe_items["validation"]
        test_items = safe_items["test"]
    else:
        # A flat dataset uses disjoint validation and test sets: 10% for
        # validation and 5% for testing from each class.
        by_label = {"benign": [], "malicious": []}
        for label, apk in samples_for(dataset, args.limit_per_class):
            by_label[label].append((label, apk))
        train_items, validation_items, test_items = [], [], []
        for items in by_label.values():
            random.shuffle(items)
            n = len(items)
            n_test = max(1, int(n * 0.05)) if n >= 2 else 0
            test_items.extend(items[-n_test:] if n_test else [])
            training_pool = items[:-n_test] if n_test else items
            n_validation = max(1, int(n * 0.1)) if n >= 3 else 0
            validation_items.extend(training_pool[-n_validation:] if n_validation else [])
            train_items.extend(training_pool[:-n_validation] if n_validation else training_pool)
    train_limit = args.limit_per_class
    validation_limit = (
        max(1, int(args.limit_per_class * 0.10))
        if args.limit_per_class is not None else None
    )
    test_limit = (
        max(1, int(args.limit_per_class * 0.05))
        if args.limit_per_class is not None else None
    )
    train_prepare_args = (analysis_dir, train_limit, args.max_paths, args.path_cutoff, False)
    validation_prepare_args = (analysis_dir, validation_limit, args.max_paths, args.path_cutoff, False)
    test_prepare_args = (analysis_dir, test_limit, args.max_paths, args.path_cutoff, False)
    train = prepare_split(
        train_root, "train", *train_prepare_args, train_items, args.sample_timeout,
        args.analysis_workers, no_apk=args.no_apk,
        taint_enabled=args.taint_enabled,
    )
    if not train:
        raise SystemExit("No training analyses were produced")
    validation = prepare_split(
        dataset / "validation", "validation", *validation_prepare_args, validation_items,
        args.sample_timeout, args.analysis_workers, no_apk=args.no_apk,
        taint_enabled=args.taint_enabled,
    ) if has_splits and (dataset / "validation").is_dir() else (
        prepare_split(
            dataset, "validation", *validation_prepare_args, validation_items,
            args.sample_timeout, args.analysis_workers, no_apk=args.no_apk,
            taint_enabled=args.taint_enabled,
        ) if validation_items or args.no_apk else []
    )
    test = prepare_split(
        dataset / "test", "test", *test_prepare_args, test_items,
        args.sample_timeout, args.analysis_workers, no_apk=args.no_apk,
        taint_enabled=args.taint_enabled,
    ) if has_splits and (dataset / "test").is_dir() else (
        prepare_split(
            dataset, "test", *test_prepare_args, test_items,
            args.sample_timeout, args.analysis_workers, no_apk=args.no_apk,
            taint_enabled=args.taint_enabled,
        ) if test_items or args.no_apk else []
    )
    replay_count = 0
    if args.resume and not args.no_replay:
        replay = cached_training_replay(analysis_dir, {item.get("input") for item in train})
        replay_count = len(replay)
        train.extend(replay)
        if replay_count:
            print(f"continual_replay={replay_count}")

    checkpoint = None
    if args.resume:
        if not args.resume.is_file():
            raise SystemExit(f"Resume checkpoint does not exist: {args.resume}")
        model, encoder, checkpoint = load_checkpoint(args.resume, device=args.device)
        print(f"resuming checkpoint={args.resume} previous_epoch={checkpoint.get('epoch', 0)}")
    else:
        encoder = AnalysisFeatureEncoder().fit(train)
    encoded = [encoder.encode(item) for item in train]
    if checkpoint is None:
        model = GraphPathClassifier(encoder, hidden_size=args.hidden_size, graph_layers=args.graph_layers).to(args.device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.learning_rate)
    if checkpoint is not None and checkpoint.get("optimizer_state_dict"):
        try:
            optimizer.load_state_dict(checkpoint["optimizer_state_dict"])
        except (KeyError, RuntimeError, ValueError) as exc:
            print(f"warning: optimizer state was not restored: {exc}", file=sys.stderr)
    positives = sum(item.get("sample_label") == "malicious" for item in train)
    negatives = len(train) - positives
    graph_pos_weight = negatives / max(1, positives)
    model_path = args.output_dir / "model.pt"
    starting_epoch = int((checkpoint or {}).get("epoch") or 0)
    best_state = None
    best_score = float("-inf")
    best_threshold = args.threshold
    model.train()
    completed_epochs = 0
    for local_epoch in range(1, args.epochs + 1):
        epoch = starting_epoch + local_epoch
        order = list(range(len(encoded)))
        random.shuffle(order)
        losses = []
        for index in order:
            optimizer.zero_grad(set_to_none=True)
            loss = training_loss(
                model(encoded[index]), encoded[index],
                graph_pos_weight=graph_pos_weight,
            )
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            losses.append(float(loss.detach().cpu()))
        mean_loss = sum(losses) / max(1, len(losses))
        if validation:
            validation_metrics, validation_rows = evaluate(model, encoder, validation, args.threshold, args.device)
            epoch_threshold = choose_threshold(validation_rows)
            validation_metrics = classification_metrics(validation_rows, epoch_threshold)
            score = validation_metrics["f1"]
            print(f"epoch={epoch} loss={mean_loss:.6f} val_f1={score:.4f} val_threshold={epoch_threshold:.2f}")
            if score > best_score + args.min_delta:
                best_score = score
                best_threshold = epoch_threshold
                best_state = copy.deepcopy(model.state_dict())
            model.train()
        else:
            print(f"epoch={epoch} loss={mean_loss:.6f}")
        completed_epochs = local_epoch
        save_checkpoint(
            model_path, model, encoder, optimizer=optimizer,
            epoch=epoch,
        )

    if best_state is not None:
        model.load_state_dict(best_state)
    save_checkpoint(
        model_path, model, encoder, optimizer=optimizer,
        epoch=starting_epoch + completed_epochs,
    )
    result = {
        "model": str(model_path.resolve()),
        "train_count": len(train),
        "validation_count": len(validation),
        "test_count": len(test),
        "threshold": best_threshold,
        "seed": args.seed,
        "resumed_from": str(args.resume.resolve()) if args.resume else None,
        "starting_epoch": starting_epoch,
        "completed_epoch": starting_epoch + completed_epochs,
        "continual_learning": bool(args.resume),
        "replay_count": replay_count,
        "hyperparameters": {
            "epochs_requested": args.epochs,
            "hidden_size": args.hidden_size,
            "graph_layers": args.graph_layers,
            "learning_rate": args.learning_rate,
            "max_paths": args.max_paths,
            "path_cutoff": args.path_cutoff,
            "sample_timeout": args.sample_timeout,
            "analysis_workers": args.analysis_workers,
            "graph_positive_weight": graph_pos_weight,
        },
    }
    for name, records in (("validation", validation), ("test", test)):
        if records:
            metrics, rows = evaluate(model, encoder, records, best_threshold, args.device)
            result[name] = metrics
            (args.output_dir / f"{name}-predictions.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print_metrics(name, metrics)
    (args.output_dir / "training-report.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"saved model: {model_path}")
    print(f"saved report: {args.output_dir / 'training-report.json'}")


if __name__ == "__main__":
    main()
