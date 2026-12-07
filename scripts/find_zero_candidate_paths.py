#!/usr/bin/env python3
"""Find APKs whose analysis has no candidate source-to-sink paths.

The script analyzes each APK with ``--max-paths 1``.  That is enough to
distinguish zero paths from one-or-more paths while avoiding a large path
report for every sample.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Analyze malware APKs and list samples with zero candidate paths."
    )
    parser.add_argument("--dataset", type=Path, default=Path("dataset/Malware"))
    parser.add_argument("--out", type=Path, default=Path("zero-path-analyses"))
    parser.add_argument("--report", type=Path, default=Path("zero-candidate-paths.txt"))
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=180, help="Seconds per APK (default: 180)")
    parser.add_argument(
        "--no-resume",
        action="store_true",
        help="Reanalyze APKs even when an analysis.json already exists",
    )
    return parser.parse_args()


def analysis_path(out_dir: Path) -> Path:
    return out_dir / "modular" / "analysis" / "analysis.json"


def read_candidate_count(path: Path) -> int:
    with path.open(encoding="utf-8") as stream:
        result = json.load(stream)
    statistics = result.get("statistics", {})
    count = statistics.get("candidate_path_count")
    if count is None:
        count = len(result.get("candidate_paths", []))
    return int(count)


def analyze_one(apk: Path, args) -> dict:
    name = apk.stem
    sample_out = args.out / name
    result_path = analysis_path(sample_out)
    if result_path.exists() and not args.no_resume:
        try:
            return {"apk": apk, "status": "complete", "paths": read_candidate_count(result_path), "resumed": True}
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return {"apk": apk, "status": "failed", "error": f"invalid existing result: {exc}"}

    sample_out.mkdir(parents=True, exist_ok=True)
    log_path = sample_out / "analysis.log"
    command = [
        sys.executable,
        "-m",
        "nativespecter.cli",
        "analyze",
        str(apk),
        "--out",
        str(sample_out),
        "--max-paths",
        "1",
    ]
    try:
        with log_path.open("w", encoding="utf-8") as log:
            completed = subprocess.run(
                command,
                cwd=Path(__file__).resolve().parents[1],
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=args.timeout,
                check=False,
            )
        if completed.returncode != 0 or not result_path.exists():
            return {
                "apk": apk,
                "status": "failed",
                "error": f"exit={completed.returncode}; see {log_path}",
            }
        return {"apk": apk, "status": "complete", "paths": read_candidate_count(result_path), "resumed": False}
    except subprocess.TimeoutExpired:
        return {"apk": apk, "status": "timeout", "error": f"after {args.timeout}s; see {log_path}"}
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"apk": apk, "status": "failed", "error": str(exc)}


def main() -> int:
    args = parse_args()
    if args.workers < 1:
        raise SystemExit("--workers must be at least 1")
    if not args.dataset.is_dir():
        raise SystemExit(f"Dataset directory does not exist: {args.dataset}")

    args.dataset = args.dataset.resolve()
    args.out = args.out.resolve()
    args.report = args.report.resolve()

    args.out.mkdir(parents=True, exist_ok=True)
    apks = sorted(args.dataset.glob("*.apk"))
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(analyze_one, apk, args): apk for apk in apks}
        for index, future in enumerate(as_completed(futures), 1):
            result = future.result()
            results.append(result)
            if result["status"] == "complete":
                print(f"[{index}/{len(apks)}] {result['apk'].name}: {result['paths']} candidate path(s)")
            else:
                print(f"[{index}/{len(apks)}] {result['apk'].name}: {result['status']} - {result['error']}")

    results.sort(key=lambda item: item["apk"].name)
    zero = [item for item in results if item.get("status") == "complete" and item.get("paths") == 0]
    complete = [item for item in results if item.get("status") == "complete"]
    failed = [item for item in results if item.get("status") != "complete"]

    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("w", encoding="utf-8") as report:
        report.write(f"dataset={args.dataset}\n")
        report.write(f"total_apks={len(apks)}\n")
        report.write(f"completed={len(complete)}\n")
        report.write(f"zero_candidate_paths={len(zero)}\n")
        report.write(f"failed_or_timeout={len(failed)}\n\n")
        report.write("[ZERO_CANDIDATE_PATHS]\n")
        for item in zero:
            report.write(f"{item['apk']}\n")
        report.write("\n[FAILED_OR_TIMEOUT]\n")
        for item in failed:
            report.write(f"{item['apk']}\t{item['status']}\t{item.get('error', '')}\n")

    print(f"\nReport written to {args.report}")
    print(f"Zero-candidate APKs: {len(zero)}")
    return 0 if not failed else 2


if __name__ == "__main__":
    raise SystemExit(main())
