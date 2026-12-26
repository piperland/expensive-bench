#!/usr/bin/env python3
"""Independently reproduce and verify Frontier XI v5.1 medians from the preserved 30-trial archive.

Verifies without mutating the archive:
  - Exact archive SHA-256 (637f4e75f675848371e76b684090b8a31fbb2577ebf76a493d0b7d062cad56d8)
  - Exact 30 trials (15 Expensive + 15 Firecracker, all COMPLETED)
  - Exact interleaved AB/BA pair ordering across pairs 1..15
  - Exact pinned engine/comparator/repo identities
  - Exact 6 authoritative v5.1 medians (when --verify-v51-authoritative is set)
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
EXPECTED_EXPENSIVE_COMMIT = "c9398b3f6c0bece567a572d0d675504128f711a4"
EXPECTED_FIRECRACKER_VERSION = "v1.18.0"
EXPECTED_REPO_TAR_SHA256 = "cae30af3c43682231e26730a1f99ff5158e34ee07c3cc1468886e1373c24c693"

AUTHORITATIVE_V51_MEDIANS: dict[str, dict[str, float]] = {
    "expensive": {
        "useful_work_wall_ms": 392.012,
        "provision_to_ready_ms": 1389.363,
        "snapshot_create_ms": 540.072,
        "restore_ms": 206.986,
        "trial_host_cpu_ms": 2398.242,
        "cgroup_memory_peak_bytes": 1090039808.0,
    },
    "firecracker": {
        "useful_work_wall_ms": 584.459,
        "provision_to_ready_ms": 323.004,
        "snapshot_create_ms": 1325.141,
        "restore_ms": 15.047,
        "trial_host_cpu_ms": 1502.754,
        "cgroup_memory_peak_bytes": 782327808.0,
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_historical_structure(bundle: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    trials = bundle.get("trials")
    if not isinstance(trials, list) or len(trials) != 30:
        errors.append(f"expected exactly 30 trials, got {len(trials) if isinstance(trials, list) else type(trials).__name__}")
        return errors

    ident = bundle.get("pinned_identities") or {}
    if ident.get("expensive_commit") != EXPECTED_EXPENSIVE_COMMIT:
        errors.append(f"expensive_commit mismatch: {ident.get('expensive_commit')!r}")
    if ident.get("firecracker_version") != EXPECTED_FIRECRACKER_VERSION:
        errors.append(f"firecracker_version mismatch: {ident.get('firecracker_version')!r}")
    if ident.get("repo_tar_sha256") != EXPECTED_REPO_TAR_SHA256:
        errors.append(f"repo_tar_sha256 mismatch: {ident.get('repo_tar_sha256')!r}")

    by_pair: dict[int, list[dict[str, Any]]] = {}
    for t in trials:
        if t.get("status") != "COMPLETED":
            errors.append(f"{t.get('trial_id')}: expected COMPLETED, got {t.get('status')!r}")
        p = t.get("pair_index")
        if isinstance(p, int):
            by_pair.setdefault(p, []).append(t)

    for p in range(1, 16):
        pt = by_pair.get(p, [])
        expected_order = ["expensive", "firecracker"] if (p % 2 == 1) else ["firecracker", "expensive"]
        actual_order = [t.get("engine") for t in pt]
        if actual_order != expected_order:
            errors.append(f"pair {p}: expected order {expected_order}, got {actual_order}")
    return errors


def compute_medians_from_bundle(
    bundle: dict[str, Any],
    *,
    verify_v51_authoritative: bool = False,
) -> dict[str, Any]:
    struct_errors = verify_historical_structure(bundle)
    trials = bundle.get("trials") or []
    by_engine: dict[str, list[dict[str, Any]]] = {"expensive": [], "firecracker": []}
    for t in trials:
        eng = t.get("engine")
        if eng in by_engine and t.get("status") == "COMPLETED":
            by_engine[eng].append(t)

    def med(vals: list[float]) -> float | None:
        return round(statistics.median(vals), 3) if vals else None

    medians: dict[str, dict[str, float | None]] = {}
    for eng, items in by_engine.items():
        medians[eng] = {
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

    median_errors: list[str] = []
    if verify_v51_authoritative:
        for eng, expected_map in AUTHORITATIVE_V51_MEDIANS.items():
            for metric, exp_val in expected_map.items():
                got = medians[eng].get(metric)
                if got is None or abs(got - exp_val) > 0.001:
                    median_errors.append(f"{eng}.{metric}: expected {exp_val}, got {got}")

    all_errors = struct_errors + median_errors
    return {
        "valid": len(all_errors) == 0,
        "errors": all_errors,
        "total_trials_in_bundle": len(trials),
        "completed_counts": {k: len(v) for k, v in by_engine.items()},
        "medians": medians,
    }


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
    ap = argparse.ArgumentParser(description="Reproduce and verify Frontier XI v5.1 medians.")
    ap.add_argument("path", type=Path, help="Path to preserved .zip archive or bundle.json")
    ap.add_argument(
        "--expect-sha256",
        default=EXPECTED_V51_ARCHIVE_SHA256,
        help="Expected SHA-256 when reading a .zip archive (pass empty string to skip).",
    )
    ap.add_argument(
        "--verify-v51-authoritative",
        action="store_true",
        help="Require exact match against all 6 CTO-reproduced v5.1 medians and 30-trial structure.",
    )
    args = ap.parse_args(argv)

    if args.path.suffix == ".zip":
        digest, member, bundle = load_bundle_from_archive(args.path)
        if args.expect_sha256 and digest != args.expect_sha256:
            print(json.dumps({"valid": False, "error": "sha256_mismatch", "expected": args.expect_sha256, "actual": digest}, indent=2))
            return 2
        res = compute_medians_from_bundle(bundle, verify_v51_authoritative=args.verify_v51_authoritative)
        res["archive_sha256"] = digest
        res["bundle_member"] = member
    else:
        bundle = json.loads(args.path.read_text(encoding="utf-8"))
        res = compute_medians_from_bundle(bundle, verify_v51_authoritative=args.verify_v51_authoritative)
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
