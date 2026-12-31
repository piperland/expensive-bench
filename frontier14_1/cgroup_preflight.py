#!/usr/bin/env python3
"""Exercise the real nested-cgroup runner path with a harmless child process."""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "frontier13-calc-repo"))
sys.path.insert(0, str(REPO_ROOT / "frontier14_1"))

import runner as production_runner  # noqa: E402
from runtime import (  # noqa: E402
    HierarchySampler,
    cleanup_hierarchy,
    collect_hierarchical_accounting,
    prepare_trial_hierarchy,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    name = "frontier14_preflight_" + uuid.uuid4().hex
    receipt: dict[str, Any] = {
        "status": "FAILED",
        "preflight_id": name,
        "parent": str(args.parent.resolve()),
        "engine_executed": False,
        "workload_trials_executed": 0,
    }
    hierarchy: dict[str, Any] | None = None
    cleanup_result: dict[str, Any] | None = None
    try:
        hierarchy = prepare_trial_hierarchy(args.parent, name)
        root = Path(hierarchy["trial_root_path"])
        producer = Path(hierarchy["producer_path"])
        sampler = HierarchySampler(root, producer, interval_ms=50)
        command = [
            sys.executable,
            "-c",
            "import time; time.sleep(0.6); print('frontier-xiv1-cgroup-preflight-ok')",
        ]
        rc, timed_out, stdout, stderr, process_wall_ms, process_cleanup, placement = production_runner._run_in_cgroup(
            command,
            os.environ.copy(),
            producer,
            timeout_s=10,
            hierarchy_sampler=sampler,
        )
        sampler_receipt = process_cleanup.get("hierarchical_sampler_receipt")
        accounting = None
        accounting_error = None
        if isinstance(sampler_receipt, dict):
            try:
                sampled_wall_ms = (
                    float(sampler_receipt["trial_end_monotonic_s"])
                    - float(sampler_receipt["trial_start_monotonic_s"])
                ) * 1000.0
                accounting = collect_hierarchical_accounting(
                    root, producer, sampler_receipt, sampled_wall_ms, interval_ms=50
                )
            except Exception as exc:
                accounting_error = f"{type(exc).__name__}: {exc}"
        else:
            accounting_error = "sampler receipt missing"
        cleanup_result = cleanup_hierarchy(root, producer)
        ok = (
            rc == 0
            and not timed_out
            and "frontier-xiv1-cgroup-preflight-ok" in stdout
            and placement.get("placed") is True
            and placement.get("proc_cgroup_match") is True
            and process_cleanup.get("cleanup_confirmed") is True
            and accounting is not None
            and accounting_error is None
            and cleanup_result.get("producer_removed") is True
            and cleanup_result.get("trial_root_removed") is True
            and not cleanup_result.get("errors")
        )
        receipt.update({
            "status": "PASS" if ok else "FAILED",
            "hierarchy": hierarchy,
            "command": command,
            "exit_code": rc,
            "timed_out": timed_out,
            "process_wall_ms": process_wall_ms,
            "stdout": stdout,
            "stderr": stderr,
            "placement": placement,
            "process_cleanup": process_cleanup,
            "sampler_receipt": sampler_receipt,
            "accounting": accounting,
            "accounting_error": accounting_error,
            "hierarchy_cleanup": cleanup_result,
        })
    except Exception as exc:
        receipt["error"] = f"{type(exc).__name__}: {exc}"
        if hierarchy is not None and cleanup_result is None:
            cleanup_result = cleanup_hierarchy(
                Path(hierarchy["trial_root_path"]), Path(hierarchy["producer_path"])
            )
            receipt["hierarchy_cleanup"] = cleanup_result
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0 if receipt.get("status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
