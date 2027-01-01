#!/usr/bin/env python3
"""
EXPENSIVE Frontier XIV.1 Executable Qualification & Hierarchical Cgroup v2 Accounting Contract.

Implements strict per-trial hierarchical cgroup v2 accounting with a nested `producer` scope,
binary SHA-256 identity binding, independent retained-disk verification hooks, phase
reconciliation, memory residency + coverage + sampling overhead validation, cleanup tracking,
and terminal-status qualification gates.

Missing, non-finite, negative, unreconciled, or unverified cgroup metrics NEVER qualify as
complete whole-lifecycle economics.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REQUIRED_TRIAL_METRICS = (
    "cpu_usage_usec",
    "cpu_user_usec",
    "cpu_system_usec",
    "memory_peak_bytes",
    "memory_residency_mib_s",
    "memory_sample_coverage_ratio",
    "memory_sampling_overhead_ms",
    "io_read_bytes",
    "io_write_bytes",
    "wall_duration_ms",
)

REQUIRED_PRODUCER_METRICS = (
    "producer_cpu_usage_usec",
    "producer_cpu_user_usec",
    "producer_cpu_system_usec",
    "producer_memory_peak_bytes",
    "producer_memory_residency_mib_s",
    "producer_io_read_bytes",
    "producer_io_write_bytes",
)
REQUIRED_PHASE_DURATIONS_MS = (
    "provision_to_ready_ms",
    "extract_ms",
    "compile_and_initial_test_ms",
    "edit_recompile_and_verify_ms",
    "simulated_model_idle_ms",
    "snapshot_create_ms",
    "restore_ms",
    "restore_to_first_cmd_ms",
    "followup_verify_ms",
    "destroy_ms",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_cpu_stat(text: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            out[parts[0]] = int(parts[1])
    for req in ("usage_usec", "user_usec", "system_usec"):
        if req not in out:
            raise ValueError(f"cpu.stat missing required key: {req}")
    return out


def parse_io_stat(text: str, *, allow_empty: bool = False) -> Tuple[int, int]:
    import runtime as _runtime
    return _runtime.parse_io_stat(text, allow_empty=allow_empty)


def compute_memory_residency_mib_s(
    samples: List[Tuple[float, int]],
    trial_start_s: float,
    trial_end_s: float,
) -> Tuple[float, float]:
    """
    Trapezoidal integration of memory.current (bytes) over monotonic timestamps (seconds).
    Returns (residency_mib_s, coverage_ratio).
    """
    duration_s = trial_end_s - trial_start_s
    if not math.isfinite(duration_s) or duration_s <= 0.0:
        raise ValueError("trial duration must be finite and > 0")
    if len(samples) < 2:
        raise ValueError("at least 2 memory.current samples are required")

    ordered = sorted(samples, key=lambda pair: pair[0])
    total_byte_s = 0.0
    for i in range(1, len(ordered)):
        t0, b0 = ordered[i - 1]
        t1, b1 = ordered[i]
        if not (math.isfinite(t0) and math.isfinite(t1)) or t1 < t0:
            raise ValueError("timestamps must be finite and non-decreasing")
        if b0 < 0 or b1 < 0:
            raise ValueError("memory.current sample cannot be negative")
        total_byte_s += 0.5 * (b0 + b1) * (t1 - t0)

    covered_s = max(0.0, min(ordered[-1][0], trial_end_s) - max(ordered[0][0], trial_start_s))
    coverage_ratio = min(1.0, covered_s / duration_s)
    residency_mib_s = total_byte_s / (1024.0 * 1024.0)
    return residency_mib_s, coverage_ratio


def _is_finite_nonnegative(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val)) and float(val) >= 0.0


def verify_binary_binding(binary_path: Path, expected_sha256: str) -> Dict[str, Any]:
    if not binary_path.is_file():
        return {"ok": False, "error": f"binary missing: {binary_path}"}
    actual = sha256_file(binary_path)
    ok = actual == expected_sha256
    return {
        "ok": ok,
        "path": str(binary_path),
        "expected_sha256": expected_sha256,
        "actual_sha256": actual,
        "error": None if ok else "binary_sha256_mismatch",
    }


def verify_retained_disk_artifact(
    retained_disk_path: Path,
    expected_sha256: Optional[str],
    required_marker: bytes,
) -> Dict[str, Any]:
    if not retained_disk_path.is_file():
        return {"ok": False, "error": "retained_disk_missing"}
    actual_sha = sha256_file(retained_disk_path)
    if expected_sha256 is not None and actual_sha != expected_sha256:
        return {
            "ok": False,
            "error": "retained_disk_sha256_mismatch",
            "expected_sha256": expected_sha256,
            "actual_sha256": actual_sha,
        }
    # Bounded-memory streaming scan (64 KiB buffer, matching Frontier XII.1 semantics)
    found = False
    tail = b""
    keep = max(0, len(required_marker) - 1)
    total_read = 0
    with retained_disk_path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            total_read += len(chunk)
            if not found:
                window = tail + chunk
                if required_marker in window:
                    found = True
                tail = window[-keep:] if keep else b""
    return {
        "ok": found,
        "sha256": actual_sha,
        "bytes_scanned": total_read,
        "marker_found": found,
        "error": None if found else "required_marker_not_found",
    }


@dataclass
class TrialValidationResult:
    qualified: bool
    complete_economics_qualified: bool
    errors: List[str]
    summary: Dict[str, Any]


def validate_trial_receipt(
    receipt: Dict[str, Any],
    contract: Dict[str, Any],
) -> TrialValidationResult:
    errors: List[str] = []
    cg_cfg = contract["hierarchical_cgroup_v2_accounting"]
    inv = cg_cfg["invariants"]

    # 1. Terminal status & cleanup
    if receipt.get("status") != "completed":
        errors.append(f"non_terminal_status:{receipt.get('status')}")
    if receipt.get("exit_code") != 0:
        errors.append(f"nonzero_exit_code:{receipt.get('exit_code')}")
    if receipt.get("cleanup_verified") is not True:
        errors.append("cleanup_not_verified")
    if receipt.get("binary_binding_verified") is not True:
        errors.append("binary_binding_not_verified")
    if receipt.get("retained_disk_verified") is not True:
        errors.append("retained_disk_not_verified")

    # 2. Hierarchical cgroup v2 structure & placement
    cg = receipt.get("cgroup_v2")
    if not isinstance(cg, dict):
        errors.append("cgroup_v2_missing")
        return TrialValidationResult(False, False, errors, {"error_count": len(errors)})

    trial = cg.get("trial_root")
    producer = cg.get("nested_producer")
    if not isinstance(trial, dict) or not isinstance(producer, dict):
        errors.append("cgroup_v2_hierarchy_incomplete")
        return TrialValidationResult(False, False, errors, {"error_count": len(errors)})

    if cg.get("hierarchy_verified") is not True:
        errors.append("cgroup_hierarchy_not_verified")
    if cg.get("complete_lifecycle_economics_qualified") is not False:
        errors.append("complete_lifecycle_economics_must_remain_unqualified")
    if not isinstance(cg.get("scope_disclosure"), str) or not cg.get("scope_disclosure", "").strip():
        errors.append("cgroup_scope_disclosure_missing")
    if producer.get("producer_pid_placement_verified") is not True:
        errors.append("producer_pid_placement_not_verified")
    sampling = cg.get("sampling_diagnostics")
    if not isinstance(sampling, dict):
        errors.append("sampling_diagnostics_missing")
    else:
        if sampling.get("valid") is not True:
            errors.append("sampling_diagnostics_not_valid")
        if sampling.get("failure_reasons") != []:
            errors.append("sampling_diagnostics_has_failure_reasons")
        for key in ("sample_count", "root_sample_count", "producer_sample_count"):
            value = sampling.get(key)
            if not isinstance(value, int) or isinstance(value, bool) or value < 2:
                errors.append(f"sampling_{key}_invalid")
        if sampling.get("root_sample_count") != sampling.get("producer_sample_count"):
            errors.append("root_producer_sample_count_mismatch")
        for key in ("observer_wall_duration_ms", "sampling_overhead_ms", "sampling_overhead_ratio",
                    "root_memory_sample_coverage_ratio", "producer_memory_sample_coverage_ratio",
                    "memory_sample_window_ms"):
            if not _is_finite_nonnegative(sampling.get(key)):
                errors.append(f"sampling_{key}_invalid")
        if _is_finite_nonnegative(sampling.get("observer_wall_duration_ms")) and sampling["observer_wall_duration_ms"] <= 0:
            errors.append("sampling_observer_wall_must_be_positive")
        if (_is_finite_nonnegative(sampling.get("sampling_overhead_ratio"))
                and sampling["sampling_overhead_ratio"] > float(inv["max_memory_sampling_overhead_ratio"])):
            errors.append("sampling_overhead_ratio_exceeds_limit")
        min_cov = float(inv["min_memory_sample_coverage_ratio"])
        for key in ("root_memory_sample_coverage_ratio", "producer_memory_sample_coverage_ratio"):
            value = sampling.get(key)
            if _is_finite_nonnegative(value) and (value < min_cov or value > 1.0):
                errors.append(f"{key}_out_of_bounds")
        overhead = sampling.get("sampling_overhead_ms")
        observer_wall = sampling.get("observer_wall_duration_ms")
        ratio = sampling.get("sampling_overhead_ratio")
        if _is_finite_nonnegative(overhead) and _is_finite_nonnegative(observer_wall) and observer_wall > 0 and _is_finite_nonnegative(ratio):
            if not math.isclose(float(overhead) / float(observer_wall), float(ratio), rel_tol=1e-6, abs_tol=1e-9):
                errors.append("sampling_overhead_ratio_mismatch")
        if _is_finite_nonnegative(trial.get("memory_sample_coverage_ratio")) and _is_finite_nonnegative(sampling.get("root_memory_sample_coverage_ratio")):
            if not math.isclose(float(trial["memory_sample_coverage_ratio"]), float(sampling["root_memory_sample_coverage_ratio"]), rel_tol=1e-6, abs_tol=1e-9):
                errors.append("sampling_root_coverage_metric_mismatch")
        if _is_finite_nonnegative(trial.get("memory_sampling_overhead_ms")) and _is_finite_nonnegative(overhead):
            if not math.isclose(float(trial["memory_sampling_overhead_ms"]), float(overhead), rel_tol=1e-6, abs_tol=1e-6):
                errors.append("sampling_overhead_metric_mismatch")
        if _is_finite_nonnegative(trial.get("wall_duration_ms")) and _is_finite_nonnegative(sampling.get("memory_sample_window_ms")):
            if not math.isclose(float(trial["wall_duration_ms"]), float(sampling["memory_sample_window_ms"]), rel_tol=0.01, abs_tol=2.0):
                errors.append("sampling_memory_window_mismatch")
    escaped = producer.get("producer_escaped_pids")
    if not isinstance(escaped, int) or isinstance(escaped, bool) or escaped != 0:
        errors.append(f"producer_escaped_pids_nonzero:{escaped}")

    # 3. Strict finite & non-negative validation on all required metrics
    for key in REQUIRED_TRIAL_METRICS:
        if key not in trial or not _is_finite_nonnegative(trial[key]):
            errors.append(f"invalid_trial_metric:{key}")
    for key in REQUIRED_PRODUCER_METRICS:
        if key not in producer or not _is_finite_nonnegative(producer[key]):
            errors.append(f"invalid_producer_metric:{key}")

    if errors:
        return TrialValidationResult(False, False, errors, {"error_count": len(errors)})

    # 4. Hierarchical reconciliation invariants
    tol_usec = float(inv["producer_cpu_le_trial_cpu_tolerance_usec"])
    if float(producer["producer_cpu_usage_usec"]) > float(trial["cpu_usage_usec"]) + tol_usec:
        errors.append("producer_cpu_exceeds_trial_root_cpu")

    if float(producer["producer_memory_peak_bytes"]) > float(trial["memory_peak_bytes"]):
        errors.append("producer_memory_peak_exceeds_trial_root_peak")

    if float(producer["producer_io_read_bytes"]) > float(trial["io_read_bytes"]):
        errors.append("producer_io_read_exceeds_trial_root_io_read")

    if float(producer["producer_io_write_bytes"]) > float(trial["io_write_bytes"]):
        errors.append("producer_io_write_exceeds_trial_root_io_write")

    # CPU user + system reconciliation with usage_usec
    tol_ratio = float(inv["cpu_user_plus_system_reconciliation_tolerance_ratio"])
    for label, usage, user, system in (
        ("trial", trial["cpu_usage_usec"], trial["cpu_user_usec"], trial["cpu_system_usec"]),
        ("producer", producer["producer_cpu_usage_usec"], producer["producer_cpu_user_usec"], producer["producer_cpu_system_usec"]),
    ):
        usage_f = float(usage)
        sum_f = float(user) + float(system)
        if usage_f > 0 and abs(usage_f - sum_f) > max(2000.0, usage_f * tol_ratio):
            errors.append(f"{label}_cpu_user_system_mismatch")

    # Phase timing reconciliation (sum of recorded phases must not exceed wall_duration_ms beyond 5ms jitter)
    phases = receipt.get("phase_durations_ms")
    if not isinstance(phases, dict):
        errors.append("phase_durations_missing")
    else:
        phase_sum = 0.0
        for required in REQUIRED_PHASE_DURATIONS_MS:
            if required not in phases:
                errors.append(f"missing_phase_duration:{required}")
        for pk, pv in phases.items():
            if not _is_finite_nonnegative(pv):
                errors.append(f"invalid_phase_duration:{pk}")
            else:
                phase_sum += float(pv)
        wall_ms = float(trial["wall_duration_ms"])
        if wall_ms <= 0.0:
            errors.append("wall_duration_must_be_positive")
        elif phase_sum > wall_ms + 5.0:
            errors.append("phase_sum_exceeds_wall_duration")

    # Coverage and sampling overhead gates
    cov = float(trial["memory_sample_coverage_ratio"])
    if cov < float(inv["min_memory_sample_coverage_ratio"]) or cov > 1.0:
        errors.append(f"memory_sample_coverage_out_of_bounds:{cov}")

    wall_ms = float(trial["wall_duration_ms"])
    overhead_ms = float(trial["memory_sampling_overhead_ms"])
    if not isinstance(sampling, dict) or sampling.get("sampling_overhead_ratio", math.inf) > float(inv["max_memory_sampling_overhead_ratio"]):
        errors.append("memory_sampling_overhead_exceeds_limit")

    ok = len(errors) == 0
    return TrialValidationResult(
        qualified=ok,
        # The trial-root cgroup covers the producer hierarchy, not outer cloning,
        # independent host verification, or cgroup teardown. Component evidence
        # can be valid without qualifying complete end-to-end economics.
        complete_economics_qualified=False,
        errors=errors,
        summary={
            "trial_cpu_ms": float(trial["cpu_usage_usec"]) / 1000.0,
            "producer_cpu_ms": float(producer["producer_cpu_usage_usec"]) / 1000.0,
            "trial_wall_ms": wall_ms,
            "memory_peak_mib": float(trial["memory_peak_bytes"]) / (1024.0 * 1024.0),
            "memory_residency_mib_s": float(trial["memory_residency_mib_s"]),
            "coverage_ratio": cov,
            "sampling_overhead_ms": overhead_ms,
            "sampling_overhead_ratio": (sampling or {}).get("sampling_overhead_ratio") if isinstance(sampling, dict) else None,
            "observer_wall_duration_ms": (sampling or {}).get("observer_wall_duration_ms") if isinstance(sampling, dict) else None,
            "sampling_sample_count": (sampling or {}).get("sample_count") if isinstance(sampling, dict) else None,
            "producer_coverage_ratio": (sampling or {}).get("producer_memory_sample_coverage_ratio") if isinstance(sampling, dict) else None,
            "error_count": len(errors),
            "complete_lifecycle_economics": "NOT_QUALIFIED_OUTER_SCOPES_UNMEASURED",
        },
    )


def validate_campaign_contract(contract: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    reg = contract.get("preserved_regression_suite", {})
    if reg.get("total_preserved_regressions") != 86:
        errs.append("expected_86_preserved_regressions")
    br = reg.get("breakdown", {})
    if sum(br.values()) != 86 or br.get("frontier_xi") != 49 or br.get("frontier_xii") != 14 or br.get("frontier_xiii") != 11 or br.get("orchestration") != 12:
        errs.append("regression_breakdown_mismatch")
    if reg.get("frontier_xiv_1_contract_tests_added") != 16:
        errs.append("expected_16_frontier_xiv1_contract_tests")

    hw = contract.get("core_hardware_qualification_suite", {})
    if hw.get("total_kvm_tests") != 46 or hw.get("gnu_kvm_tests") != 23 or hw.get("musl_kvm_tests") != 23:
        errs.append("core_hardware_test_count_mismatch")

    tm = contract.get("hardware_trial_matrix", {})
    if (
        tm.get("integration_triplets") != 1
        or tm.get("balanced_primary_triplets") != 18
        or tm.get("isolated_diagnostic_triplets") != 3
        or tm.get("total_triplets") != 22
    ):
        errs.append("trial_matrix_mismatch")
    if tm.get("independent_retained_disk_verification") is not True:
        errs.append("retained_disk_verification_disabled")
    if contract.get("hierarchical_cgroup_v2_accounting", {}).get("invariants", {}).get("missing_or_invalid_metrics_qualify_complete_economics") is not False:
        errs.append("missing_metrics_must_never_qualify")
    calibration = contract.get("sampling_calibration", {})
    expected_cohorts = [
        {"name": "short_integration", "work_units": 64, "performance_gate": False},
        {"name": "medium_fixed_work", "work_units": 512, "performance_gate": True, "minimum_observer_wall_ms": 250},
        {"name": "long_fixed_work", "work_units": 2048, "performance_gate": True, "minimum_observer_wall_ms": 1000},
    ]
    if calibration.get("cohorts") != expected_cohorts:
        errs.append("sampling_calibration_cohort_contract_mismatch")
    if calibration.get("max_sampling_overhead_ratio") != 0.05:
        errs.append("sampling_overhead_limit_must_remain_5_percent")
    if calibration.get("min_memory_sample_coverage_ratio") != 0.90:
        errs.append("sampling_coverage_limit_must_remain_90_percent")
    if calibration.get("competitive_measurements_include_calibration") is not False:
        errs.append("calibration_must_be_separate_from_competitive_trials")
    if calibration.get("padding_or_sleep_to_meet_duration_is_prohibited") is not True:
        errs.append("calibration_must_not_pad_duration")
    return errs
