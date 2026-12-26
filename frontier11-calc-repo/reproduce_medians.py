#!/usr/bin/env python3
"""Independently reproduce Frontier XI v5.1 medians from the preserved 30-trial hardware archive.

Verifies the archive SHA-256 against the authoritative checksum without mutating the archive,
extracts all 30 trial records from bundle.json in memory, and computes exact medians for:
  - useful_work_wall_ms
  - provision_to_ready_ms
  - snapshot_create_ms
  - restore_ms
  - trial_host_cpu_ms
  - cgroup_memory_peak_bytes
  - plus outer disk_clone_ms and IO read/write bytes
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import zipfile
from pathlib import Path
from typing import Any

EXPECTED_V51_ARCHIVE_SHA256 = "637f4e75f675848371e76b684090b8a31fbb2577ebf76a493d0b7d062cad56d8"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_medians_from_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    trials = bundle.get("trials") or []
    by_engine: dict[str, list[dict[str, Any]]] = {"expensive": [], "firecracker": []}
    for t in trials:
        eng = t.get("engine")
        if eng in by_engine and t.get("status") == "COMPLETED":
            by_engine[eng].append(t)

    def med(vals: list[float]) -> float | None:
        return round(statistics.median(vals), 3) if vals else None

    out: dict[str, Any] = {
        "total_trials_in_bundle": len(trials),
        "completed_counts": {k: len(v) for k, v in by_engine.items()},
        "medians": {},
    }
    for eng, items in by_engine.items():
        out["medians"][eng] = {
            "useful_work_wall_ms": med([float(t["timing"]["useful_work_wall_ms"]) for t in items]),
            "provision_to_ready_ms": med([float(t["timing"]["provision_to_ready_ms"]) for t in items]),
            "snapshot_create_ms": med([float(t["timing"]["snapshot_create_ms"]) for t in items]),
            "restore_ms": med([float(t["timing"]["restore_ms"]) for t in items]),
            "trial_host_cpu_ms": med([float(t["accounting"]["trial_host_cpu_ms"]) for t in items]),
            "cgroup_memory_peak_bytes": med([float(t["accounting"]["cgroup_memory_peak_bytes"]) for t in items]),
            "disk_clone_ms": med([float(t["timing"]["disk_clone_ms"]) for t in items]),
            "trial_io_read_bytes": med([float(t["accounting"]["trial_io_read_bytes"]) for t in items]),
            "trial_io_write_bytes": med([float(t["accounting"]["trial_io_write_bytes"]) for t in items]),
        }
    return out


def load_bundle_from_archive(archive_path: Path) -> tuple[str, str, dict[str, Any]]:
    digest = sha256_file(archive_path)
    with zipfile.ZipFile(archive_path, "r") as zf:
        candidates = [n for n in zf.namelist() if n.endswith("bundle.json")]
        if not candidates:
            raise ValueError(f"No bundle.json found in {archive_path}")
        target = sorted(candidates, key=len)[0]
        bundle = json.loads(zf.read(target).decode("utf-8"))
    return digest, target, bundle


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Reproduce Frontier XI medians from preserved archive or bundle.json.")
    ap.add_argument("path", type=Path, help="Path to preserved .zip archive or bundle.json")
    ap.add_argument(
        "--expect-sha256",
        default=EXPECTED_V51_ARCHIVE_SHA256,
        help="Expected SHA-256 when reading a .zip archive (pass empty string to skip).",
    )
    args = ap.parse_args(argv)

    if args.path.suffix == ".zip":
        digest, member, bundle = load_bundle_from_archive(args.path)
        if args.expect_sha256 and digest != args.expect_sha256:
            print(json.dumps({"error": "sha256_mismatch", "expected": args.expect_sha256, "actual": digest}, indent=2))
            return 2
        res = compute_medians_from_bundle(bundle)
        res["archive_sha256"] = digest
        res["bundle_member"] = member
    else:
        bundle = json.loads(args.path.read_text(encoding="utf-8"))
        res = compute_medians_from_bundle(bundle)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
