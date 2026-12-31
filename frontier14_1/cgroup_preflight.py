#!/usr/bin/env python3
"""Run deterministic integration and separate fixed-work cgroup calibration cohorts."""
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
    native_observer_provenance,
    cleanup_hierarchy,
    collect_hierarchical_accounting,
    prepare_trial_hierarchy,
    sampling_diagnostics,
)

INTERVAL_MS = 25
COHORTS = (
    {"name": "short_integration", "work_units": 64, "performance_gate": False, "minimum_observer_wall_ms": 0},
    {"name": "medium_fixed_work", "work_units": 512, "performance_gate": True, "minimum_observer_wall_ms": 250},
    {"name": "long_fixed_work", "work_units": 2048, "performance_gate": True, "minimum_observer_wall_ms": 1000},
)


def _command(work_units: int) -> list[str]:
    script = (
        "import hashlib,json; payload=bytes(1048576); digest=b''; "
        f"exec('for _ in range({work_units}):\\n digest=hashlib.sha256(payload + digest).digest()'); "
        "print('frontier-xiv1-fixed-work:' + json.dumps({'work_units': "
        f"{work_units}, 'sha256': digest.hex()" + "}))"
    )
    return [sys.executable, "-c", script]


def _write_receipt(path: Path, receipt: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _run_cohort(parent: Path, cohort: dict[str, Any]) -> dict[str, Any]:
    name = "frontier14_" + cohort["name"] + "_" + uuid.uuid4().hex
    receipt: dict[str, Any] = {
        "cohort": cohort["name"],
        "performance_gate": cohort["performance_gate"],
        "work_units": cohort["work_units"],
        "minimum_observer_wall_ms": cohort["minimum_observer_wall_ms"],
        "preflight_id": name,
        "engine_executed": False,
        "competitive_trial": False,
        "status": "FAILED",
        "failure_reasons": [],
        "sampling_diagnostics": {
            "sample_count": 0,
            "observer_wall_duration_ms": None,
            "sampling_overhead_ms": None,
            "sampling_overhead_ratio": None,
            "root_memory_sample_coverage_ratio": None,
            "producer_memory_sample_coverage_ratio": None,
            "failure_reasons": ["cohort_not_started"],
            "valid": False,
        },
    }
    hierarchy: dict[str, Any] | None = None
    hierarchy_cleanup: dict[str, Any] | None = None
    try:
        hierarchy = prepare_trial_hierarchy(parent, name)
        root = Path(hierarchy["trial_root_path"])
        producer = Path(hierarchy["producer_path"])
        sampler = HierarchySampler(root, producer, interval_ms=INTERVAL_MS)
        command = _command(cohort["work_units"])
        rc, timed_out, stdout, stderr, process_wall_ms, process_cleanup, placement = production_runner._run_in_cgroup(
            command,
            os.environ.copy(),
            producer,
            timeout_s=30,
            hierarchy_sampler=sampler,
        )
        sampler_receipt = process_cleanup.get("hierarchical_sampler_receipt")
        diagnostics = (
            sampling_diagnostics(sampler_receipt, INTERVAL_MS)
            if isinstance(sampler_receipt, dict)
            else dict(receipt["sampling_diagnostics"], failure_reasons=["sampler_receipt_missing"])
        )
        execution_failures: list[str] = []
        if rc != 0:
            execution_failures.append(f"subprocess_exit_code:{rc}")
        if timed_out:
            execution_failures.append("subprocess_timed_out")
        marker = "frontier-xiv1-fixed-work:"
        completion_record = None
        for line in reversed(stdout.splitlines()):
            if line.startswith(marker):
                try:
                    candidate = json.loads(line[len(marker):])
                except json.JSONDecodeError:
                    execution_failures.append("fixed_work_completion_record_invalid_json")
                else:
                    if (isinstance(candidate, dict)
                            and candidate.get("work_units") == cohort["work_units"]
                            and isinstance(candidate.get("sha256"), str)
                            and len(candidate["sha256"]) == 64
                            and all(char in "0123456789abcdef" for char in candidate["sha256"])):
                        completion_record = candidate
                    else:
                        execution_failures.append("fixed_work_completion_record_invalid")
                break
        if completion_record is None and not any(
            reason.startswith("fixed_work_completion_record_") for reason in execution_failures
        ):
            execution_failures.append("fixed_work_completion_marker_missing")
        if placement.get("placed") is not True or placement.get("proc_cgroup_match") is not True:
            execution_failures.append("producer_placement_not_verified")
        if process_cleanup.get("cleanup_confirmed") is not True:
            execution_failures.append("process_cleanup_not_verified")
        if diagnostics.get("sample_count", 0) < 2:
            execution_failures.append("insufficient_memory_samples")
        observer_wall_ms = diagnostics.get("observer_wall_duration_ms")
        if cohort["performance_gate"]:
            try:
                accounting = collect_hierarchical_accounting(
                    root,
                    producer,
                    sampler_receipt or {},
                    float((sampler_receipt or {}).get("trial_end_monotonic_s", 0.0)
                          - (sampler_receipt or {}).get("trial_start_monotonic_s", 0.0)) * 1000.0,
                    interval_ms=INTERVAL_MS,
                )
                receipt["accounting"] = accounting
            except Exception as exc:
                receipt["accounting_error"] = f"{type(exc).__name__}: {exc}"
                if hasattr(exc, "diagnostics"):
                    diagnostics = exc.diagnostics
                execution_failures.append("sampling_accounting_gate_failed")
                execution_failures.extend(
                    f"sampling:{reason}" for reason in diagnostics.get("failure_reasons", [])
                )
            if not isinstance(observer_wall_ms, (int, float)) or observer_wall_ms < cohort["minimum_observer_wall_ms"]:
                execution_failures.append("empirical_calibration_window_below_minimum")
        else:
            receipt["classification"] = "INTEGRATION_ONLY_NOT_PERFORMANCE_QUALIFICATION"
            if not diagnostics.get("valid"):
                receipt["nonqualifying_timing_observation"] = "RECORDED_NOT_USED_AS_PERFORMANCE_GATE"
        receipt.update({
            "command": command,
            "completion_record": completion_record,
            "exit_code": rc,
            "timed_out": timed_out,
            "process_wall_ms": process_wall_ms,
            "stdout": stdout,
            "stderr": stderr,
            "placement": placement,
            "process_cleanup": process_cleanup,
            "sampler_receipt": sampler_receipt,
            "sampling_diagnostics": diagnostics,
            "hierarchy": hierarchy,
        })
        try:
            hierarchy_cleanup = cleanup_hierarchy(root, producer)
        except Exception as exc:
            hierarchy_cleanup = {
                "producer_removed": False,
                "trial_root_removed": False,
                "errors": [f"cleanup_exception:{type(exc).__name__}:{exc}"],
            }
        if hierarchy_cleanup.get("producer_removed") is not True or hierarchy_cleanup.get("trial_root_removed") is not True:
            execution_failures.append("hierarchy_cleanup_not_verified")
        if hierarchy_cleanup.get("errors"):
            execution_failures.extend(f"hierarchy_cleanup:{item}" for item in hierarchy_cleanup["errors"])
        receipt.update({
            "status": "PASS" if not execution_failures else "FAILED",
            "hierarchy_cleanup": hierarchy_cleanup,
            "failure_reasons": execution_failures,
        })
    except Exception as exc:
        receipt["error"] = f"{type(exc).__name__}: {exc}"
        receipt["failure_reasons"].append(f"preflight_exception:{type(exc).__name__}:{exc}")
        if hierarchy is not None and hierarchy_cleanup is None:
            try:
                hierarchy_cleanup = cleanup_hierarchy(
                    Path(hierarchy["trial_root_path"]), Path(hierarchy["producer_path"])
                )
            except Exception as cleanup_exc:
                hierarchy_cleanup = {
                    "producer_removed": False,
                    "trial_root_removed": False,
                    "errors": [f"cleanup_exception:{type(cleanup_exc).__name__}:{cleanup_exc}"],
                }
            receipt["hierarchy_cleanup"] = hierarchy_cleanup
        receipt["status"] = "FAILED"
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "status": "FAILED",
        "calibration_id": uuid.uuid4().hex,
        "parent": str(args.parent.resolve()),
        "sample_interval_ms": INTERVAL_MS,
        "observer_provenance": native_observer_provenance(),
        "measurement_contract": {
            "max_sampling_overhead_ratio": 0.05,
            "min_memory_sample_coverage_ratio": 0.90,
            "short_integration_cohort_is_performance_qualifying": False,
            "fixed_work_calibration_is_separate_from_competitive_trials": True,
        },
        "engine_executed": False,
        "competitive_trials_executed": 0,
        "cohorts": [],
        "failure_reasons": [],
    }
    for cohort in COHORTS:
        try:
            item = _run_cohort(args.parent, cohort)
        except Exception as exc:
            item = {
                "cohort": cohort["name"],
                "performance_gate": cohort["performance_gate"],
                "work_units": cohort["work_units"],
                "engine_executed": False,
                "competitive_trial": False,
                "status": "FAILED",
                "sampling_diagnostics": {
                    "sample_count": 0,
                    "observer_wall_duration_ms": None,
                    "sampling_overhead_ms": None,
                    "sampling_overhead_ratio": None,
                    "root_memory_sample_coverage_ratio": None,
                    "producer_memory_sample_coverage_ratio": None,
                    "failure_reasons": ["cohort_runner_exception"],
                    "valid": False,
                },
                "failure_reasons": [f"cohort_runner_exception:{type(exc).__name__}:{exc}"],
            }
        report["cohorts"].append(item)
        _write_receipt(output, report)
        if item["status"] != "PASS":
            report["failure_reasons"].extend(
                f"{item['cohort']}:{reason}" for reason in item.get("failure_reasons", [])
            )
            if cohort["performance_gate"] or any(
                reason not in ("sampling_overhead_exceeds_5_percent",
                               "trial_root_memory_coverage_below_90_percent",
                               "producer_memory_coverage_below_90_percent")
                for reason in item.get("failure_reasons", [])
            ):
                break
    gate_cohorts = [item for item in report["cohorts"] if item.get("performance_gate")]
    required_count = sum(bool(item["performance_gate"]) for item in COHORTS)
    report["status"] = (
        "PASS"
        if len(gate_cohorts) == required_count
        and all(item["status"] == "PASS" for item in gate_cohorts)
        and all(item["status"] == "PASS" for item in report["cohorts"] if not item["performance_gate"])
        else "FAILED"
    )
    if report["status"] == "PASS":
        report["qualification"] = "PRETRIAL_CGROUP_CALIBRATION_PASS"
    else:
        report["qualification"] = "NOT_ESTABLISHED"
        if not report["failure_reasons"]:
            report["failure_reasons"].append("one_or_more_calibration_cohorts_failed")
    _write_receipt(output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
