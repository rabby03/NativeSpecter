"""Leakage-safe behavior-graph training and evaluation utilities."""

from __future__ import annotations

import hashlib
import json
import random
import copy
import sys
import time
from pathlib import Path

from .analyzer import analyze_apk
from .exporters import compact_analysis
from .ml import (AnalysisFeatureEncoder, GraphPathClassifier, predict_analysis,
                 save_checkpoint, training_loss)

APP_CONTAINER_SUFFIXES = (".apk", ".xapk", ".xpk", ".apks", ".apkm")


class _Progress:
    """Small dependency-free progress bar with elapsed time and ETA."""

    def __init__(self, label, total):
        self.label = label
        self.total = max(0, total)
        self.current = 0
        self.started = time.monotonic()

    def update(self, detail=""):
        self.current += 1
        elapsed = time.monotonic() - self.started
        rate = self.current / elapsed if elapsed else 0.0
        remaining = (self.total - self.current) / rate if rate else 0.0
        width = 28
        done = int(width * self.current / self.total) if self.total else width
        bar = "=" * min(width, done) + ">" + " " * max(0, width - done - 1)
        suffix = f" {detail}" if detail else ""
        print(f"\r[{self.label}] [{bar}] {self.current}/{self.total} "
              f"elapsed={elapsed:6.1f}s eta={remaining:6.1f}s{suffix}",
              end="", file=sys.stderr, flush=True)
        if self.current >= self.total:
            print(file=sys.stderr, flush=True)


def discover_dataset(root, limit_per_class=None):
    root = Path(root).resolve()
    records = []
    for label, names in ((0.0, ("Goodware", "Benign", "benign")),
                         (1.0, ("Malware", "malicious", "Malicious"))):
        for name in names:
            directory = root / name
            if not directory.is_dir():
                continue
            containers = [path for path in directory.iterdir()
                          if path.is_file()
                          and path.suffix.lower() in APP_CONTAINER_SUFFIXES]
            for apk in sorted(containers):
                records.append({"path": apk, "label": label,
                                "class_name": "malicious" if label else "benign"})
                if limit_per_class and sum(item["label"] == label for item in records) >= limit_per_class:
                    break
            break
    if not records:
        raise FileNotFoundError(f"No Goodware/Malware APKs found under {root}")
    return records


def discover_pre_split_dataset(root, limit_per_class=None):
    """Load an existing ``train/validation/test`` dataset layout unchanged."""
    root = Path(root).resolve()
    split_aliases = {"train": ("train",),
                     "validation": ("validation", "val"),
                     "test": ("test",)}
    result = {}
    for split, aliases in split_aliases.items():
        split_root = next((root / alias for alias in aliases
                           if (root / alias).is_dir()), None)
        if split_root is None:
            raise FileNotFoundError(
                f"Pre-split dataset must contain train, validation, and test under {root}"
            )
        result[split] = discover_dataset(split_root, limit_per_class=limit_per_class)
    if not any(result.values()):
        raise FileNotFoundError(f"No APKs found in pre-split dataset {root}")
    return result


def _extracted_label(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if float(value) in (0.0, 1.0):
            return float(value)
    value = str(value or "").strip().lower()
    if value in {"benign", "goodware", "clean", "0", "false"}:
        return 0.0
    if value in {"malicious", "malware", "1", "true"}:
        return 1.0
    return None


def discover_extracted_dataset(root, limit_per_class=None):
    """Discover compact analysis JSONs without opening or processing APKs."""
    root = Path(root).resolve()
    records = []
    for report in sorted(root.rglob("analysis.json")):
        if limit_per_class and all(
            sum(item["label"] == label for item in records) >= limit_per_class
            for label in (0.0, 1.0)
        ):
            break
        try:
            analysis = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        label_value = analysis.get("sample_label")
        if label_value is None:
            label_value = analysis.get("label")
        if label_value is None:
            label_value = analysis.get("sample_class")
        label = _extracted_label(label_value)
        if label is None:
            continue
        class_name = "malicious" if label else "benign"
        records.append({"analysis_path": report, "label": label,
                        "class_name": class_name})
    if not records:
        raise FileNotFoundError(f"No labeled analysis.json files found under {root}")
    return records


def discover_pre_split_extracted_dataset(root, limit_per_class=None):
    root = Path(root).resolve()
    result = {}
    for split in ("train", "validation", "test"):
        split_root = root / split
        if not split_root.is_dir():
            raise FileNotFoundError(
                f"Extracted dataset must contain train, validation, and test under {root}"
            )
        result[split] = discover_extracted_dataset(
            split_root, limit_per_class=limit_per_class,
        )
    return result


def split_dataset(records, seed=1337, train_fraction=0.70, validation_fraction=0.15):
    """Deterministically split APKs, never paths or reports, across partitions."""
    grouped = {0.0: [], 1.0: []}
    for record in records:
        grouped[float(record["label"])].append(record)
    result = {"train": [], "validation": [], "test": []}
    rng = random.Random(seed)
    for label, items in grouped.items():
        items = list(items)
        rng.shuffle(items)
        train_end = int(len(items) * train_fraction)
        validation_end = train_end + int(len(items) * validation_fraction)
        result["train"].extend(items[:train_end])
        result["validation"].extend(items[train_end:validation_end])
        result["test"].extend(items[validation_end:])
    for values in result.values():
        values.sort(key=lambda item: str(item.get("path", item.get("analysis_path"))))
    return result


def _analysis_path(cache_root, split, record):
    digest = hashlib.sha256(str(record["path"]).encode()).hexdigest()[:16]
    return Path(cache_root) / "analyses" / split / record["class_name"] / digest / "modular" / "analysis" / "analysis.json"


def _sample_name(analysis):
    """Return a short, useful sample name for progress output."""
    value = analysis.get("dataset_path") or analysis.get("input") or "unknown APK"
    return Path(str(value)).name or str(value)


def prepare_analyses(records, split, cache_root, workers=None, max_paths=None,
                     ghidra_timeout=180, use_ghidra=False, fast=True):
    """Create only compact per-sample graph records needed by the GNN.

    Completed compact reports are reused as per-sample checkpoints.  Missing
    reports are analyzed normally, so an interrupted run continues with the
    first unfinished APK.  These are training outputs, not analysis caches.
    """
    analyses = []
    total = len(records)
    progress = _Progress(f"analysis {split}", total)
    for index, record in enumerate(records, start=1):
        report = _analysis_path(cache_root, split, record)
        out = report.parents[2]
        if report.is_file():
            try:
                analysis = json.loads(report.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                analysis = None
            if (isinstance(analysis, dict)
                    and analysis.get("feature_schema_version") == 2):
                analysis["sample_label"] = record["label"]
                analysis["dataset_class"] = record["class_name"]
                analysis["dataset_path"] = str(record["path"])
                analyses.append(analysis)
                progress.update(f"reused {record['path'].name}")
                continue
        print(f"[analysis {split}] analyzing APK: {record['path'].name}",
              file=sys.stderr, flush=True)
        analysis, _ = analyze_apk(
            record["path"], out, use_ghidra=use_ghidra,
            workers=workers, max_paths=max_paths,
            sample_label=record["label"], ghidra_timeout=ghidra_timeout,
            write_reports=False,
            fast=fast,
        )
        # The encoder consumes exactly this compact representation.  Do not
        # persist functions, raw edges, DEX/ELF reports, or visualization data.
        analysis = compact_analysis(analysis)
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps(analysis, separators=(",", ":")) + "\n",
                          encoding="utf-8")
        analysis["sample_label"] = record["label"]
        analysis["dataset_class"] = record["class_name"]
        analysis["dataset_path"] = str(record["path"])
        analyses.append(analysis)
        progress.update(f"analyzed {record['path'].name}")
    return analyses


def load_extracted_analyses(records):
    analyses = []
    for record in records:
        analysis = json.loads(Path(record["analysis_path"]).read_text(encoding="utf-8"))
        analysis["sample_label"] = record["label"]
        analysis["dataset_class"] = record["class_name"]
        analysis["dataset_path"] = str(record["analysis_path"])
        analyses.append(analysis)
    return analyses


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
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall,
            "specificity": specificity, "balanced_accuracy": balanced}


def select_threshold(rows):
    candidates = sorted({0.05 + index * 0.01 for index in range(91)} |
                        {float(probability) for _, probability in rows})
    return max(candidates, key=lambda threshold: (
        _metrics(rows, threshold)["balanced_accuracy"],
        _metrics(rows, threshold)["recall"],
        -abs(threshold - 0.5),
    )) if rows else 0.5


def train_behavior_model(dataset, output, epochs=20, seed=1337, hidden_size=128,
                         graph_layers=3, workers=None, max_paths=None, device="cpu",
                         limit_per_class=None, ghidra_timeout=180, use_ghidra=False,
                         resume=None, extracted=False,
                         full_native=False):
    import torch

    torch.manual_seed(seed)
    dataset = Path(dataset).resolve()
    if extracted:
        if (dataset / "train").is_dir() and (dataset / "test").is_dir():
            splits = discover_pre_split_extracted_dataset(
                dataset, limit_per_class=limit_per_class,
            )
        else:
            splits = split_dataset(
                discover_extracted_dataset(dataset, limit_per_class=limit_per_class),
                seed=seed,
            )
    elif (dataset / "train").is_dir() and (dataset / "test").is_dir():
        splits = discover_pre_split_dataset(dataset, limit_per_class=limit_per_class)
    else:
        records = discover_dataset(dataset, limit_per_class=limit_per_class)
        splits = split_dataset(records, seed=seed)
    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if extracted:
        prepared = {name: load_extracted_analyses(items)
                    for name, items in splits.items()}
    else:
        prepared = {name: prepare_analyses(items, name, output.parent,
                                           workers=workers, max_paths=max_paths,
                                           ghidra_timeout=ghidra_timeout,
                                           use_ghidra=use_ghidra,
                                           fast=not full_native)
                    for name, items in splits.items()}

    resume_checkpoint = None
    if resume:
        from .ml import load_checkpoint
        model, encoder, resume_checkpoint = load_checkpoint(resume, device=device)
        start_epoch = int(resume_checkpoint.get("epoch") or 0)
        if start_epoch > epochs:
            raise ValueError(
                f"Checkpoint is at epoch {start_epoch}, but --epochs is {epochs}. "
                "Set --epochs to a larger total epoch count."
            )
    else:
        # Fit categorical vocabularies on training data only.  Validation/test
        # values use <unk>, preventing split-derived feature leakage.
        encoder = AnalysisFeatureEncoder().fit(prepared["train"])
        model = GraphPathClassifier(encoder, hidden_size=hidden_size,
                                    graph_layers=graph_layers).to(device)
        start_epoch = 0
    optimizer = torch.optim.AdamW(model.parameters(), lr=2e-4, weight_decay=1e-4)
    if resume_checkpoint and resume_checkpoint.get("optimizer_state_dict"):
        optimizer.load_state_dict(resume_checkpoint["optimizer_state_dict"])
    positive_count = sum(float(item["sample_label"]) >= 0.5 for item in prepared["train"])
    negative_count = len(prepared["train"]) - positive_count
    positive_weight = negative_count / max(1.0, positive_count)
    best_state = {key: value.detach().cpu().clone()
                  for key, value in model.state_dict().items()}
    best_optimizer_state = copy.deepcopy(optimizer.state_dict())
    best_score = float("-inf")
    best_threshold = float(
        (resume_checkpoint.get("detection", {}) or {}).get("threshold", 0.5)
        if resume_checkpoint else 0.5
    )
    history = []
    for epoch in range(start_epoch, epochs):
        model.train()
        order = list(prepared["train"])
        random.Random(seed + epoch).shuffle(order)
        losses = []
        progress = _Progress(f"epoch {epoch + 1}/{epochs}", len(order))
        for analysis in order:
            print(f"[train epoch {epoch + 1}/{epochs}] analyzing APK: {_sample_name(analysis)}",
                  file=sys.stderr, flush=True)
            encoded = encoder.encode(analysis)
            optimizer.zero_grad(set_to_none=True)
            outputs = model(encoded)
            loss = training_loss(outputs, encoded,
                                 graph_pos_weight=positive_weight,
                                 path_pos_weight=positive_weight)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            optimizer.step()
            losses.append(float(loss.detach().cpu()))
            progress.update(_sample_name(analysis))
        model.eval()
        validation_rows = []
        progress = _Progress("validation", len(prepared["validation"]))
        with torch.no_grad():
            for analysis in prepared["validation"]:
                print(f"[validation] analyzing APK: {_sample_name(analysis)}",
                      file=sys.stderr, flush=True)
                prediction = predict_analysis(model, analysis, encoder, threshold=0.5, device=device)
                validation_rows.append((float(analysis["sample_label"]), float(prediction["probability"])))
                progress.update(_sample_name(analysis))
        threshold = select_threshold(validation_rows)
        metrics = _metrics(validation_rows, threshold)
        history.append({"epoch": epoch + 1, "loss": sum(losses) / max(1, len(losses)),
                        "threshold": threshold, **metrics})
        print(
            f"[epoch] {epoch + 1}/{epochs} loss={history[-1]['loss']:.4f} "
            f"val_balanced_accuracy={metrics['balanced_accuracy']:.4f} "
            f"val_threshold={threshold:.2f}",
            file=sys.stderr, flush=True,
        )
        if metrics["balanced_accuracy"] > best_score:
            best_score = metrics["balanced_accuracy"]
            best_threshold = threshold
            best_state = {key: value.detach().cpu().clone()
                          for key, value in model.state_dict().items()}
            best_optimizer_state = copy.deepcopy(optimizer.state_dict())

    if best_state is not None:
        model.load_state_dict(best_state)
        optimizer.load_state_dict(best_optimizer_state)
    test_rows = []
    model.eval()
    progress = _Progress("test", len(prepared["test"]))
    with torch.no_grad():
        for analysis in prepared["test"]:
            print(f"[test] analyzing APK: {_sample_name(analysis)}",
                  file=sys.stderr, flush=True)
            prediction = predict_analysis(model, analysis, encoder,
                                          threshold=best_threshold, device=device)
            test_rows.append((float(analysis["sample_label"]),
                              float(prediction["probability"])))
            progress.update(_sample_name(analysis))
    metadata = {"seed": seed, "dataset": str(Path(dataset).resolve()),
                "start_epoch": start_epoch, "end_epoch": epochs,
                "resumed_from": str(Path(resume).resolve()) if resume else None,
                "counts": {name: len(items) for name, items in splits.items()},
                "class_counts": {name: {
                    "benign": sum(item["label"] == 0.0 for item in items),
                    "malicious": sum(item["label"] == 1.0 for item in items),
                } for name, items in splits.items()},
                "threshold": best_threshold, "validation_balanced_accuracy": best_score,
                "test_metrics": _metrics(test_rows, best_threshold),
                "history": history, "architecture": "behavior_subgraph_full_attention_mil"}
    metadata["class_weight"] = positive_weight
    save_checkpoint(output, model, encoder, optimizer=optimizer, epoch=epochs,
                    metadata={"threshold": best_threshold,
                              "architecture": metadata["architecture"]})
    metadata_path = output.with_suffix(output.suffix + ".json")
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata
