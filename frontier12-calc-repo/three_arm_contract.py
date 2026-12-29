#!/usr/bin/env python3
"""Frontier XII three-arm schedule and independent evidence validator."""
from __future__ import annotations

import argparse
import itertools
import json
import random
import statistics
import sys
from pathlib import Path
from typing import Any

from validator import (
    ALLOWED_STATUSES,
    HEX40_RE,
    HEX64_RE,
    _is_finite_nonneg,
    _validate_cgroup_and_accounting,
    _validate_placement_and_cleanup,
    _validate_signal_classification,
    _validate_timing,
    _validate_verification,
    _validate_pinned_identities,
)

SCHEMA_VERSION = "frontierxii-three-arm-v2"
FROZEN_ENGINE_COMMIT = "c9398b3f6c0bece567a572d0d675504128f711a4"
FROZEN_ENGINE_TREE = "cabfe397bc164380ac3c50b511b01b0c13103745"
ARMS = ("expensive_original", "expensive_optimized", "firecracker")
ARM_LETTERS = {
    "expensive_original": "A",
    "expensive_optimized": "B",
    "firecracker": "C",
}
ARM_IDENTITIES = {
    "expensive_original": {
        "binary_sha256": "16bb54ed51685c78b1a4cbf533c3365a34068e70e8d8b7b05c21fd8b1bcca803",
        "instrumentation_commit": "f5f5954c45a46c21f769f616594cad1250677a89",
    },
    "expensive_optimized": {
        "binary_sha256": "39acf0b8c7126d07647d0880619d85fd1524f633fdb004e694ca7338f9a9fa17",
        "instrumentation_commit": "1d9a990e6290f3fa3bf346d078b80a054acdb540",
    },
    "firecracker": {
        "archive_sha256": "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd",
        "binary_sha256": "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba",
        "version": "v1.18.0",
    },
}
EXPECTED_TRIPLETS = {"stage1": 1, "primary": 18, "diagnostic": 3}


def verify_firecracker_identity(archive_sha256: str, executable_sha256: str, version_output: str) -> None:
    expected = ARM_IDENTITIES["firecracker"]
    if archive_sha256 != expected["archive_sha256"]:
        raise ValueError("Firecracker release archive SHA-256 mismatch")
    if executable_sha256 != expected["binary_sha256"]:
        raise ValueError("extracted Firecracker executable SHA-256 mismatch")
    if expected["version"].lstrip("v") not in version_output:
        raise ValueError("Firecracker executable version mismatch")


def build_three_arm_schedule(triplets: int, *, stage: str, seed: int = 1201) -> list[dict[str, Any]]:
    expected = EXPECTED_TRIPLETS.get(stage)
    if expected is None or triplets != expected:
        raise ValueError(f"{stage!r} requires exactly {expected!r} triplets, got {triplets}")
    permutations = list(itertools.permutations(ARMS))
    if stage == "stage1":
        orders = [("expensive_original", "expensive_optimized", "firecracker")]
    elif stage == "primary":
        orders = [order for order in permutations for _ in range(3)]
        random.Random(seed).shuffle(orders)
    else:
        orders = [permutations[i] for i in (0, 3, 5)]
        random.Random(seed).shuffle(orders)

    schedule: list[dict[str, Any]] = []
    seq = 0
    for triplet_index, order in enumerate(orders, start=1):
        pattern = "".join(ARM_LETTERS[arm] for arm in order)
        for position, arm in enumerate(order, start=1):
            seq += 1
            schedule.append({
                "trial_id": f"triplet_{triplet_index:02d}_{arm}_trial_{seq:02d}",
                "pair_index": triplet_index,
                "triplet_index": triplet_index,
                "position_in_pair": position,
                "pair_pattern": pattern,
                "engine": arm,
                "arm": ARM_LETTERS[arm],
                "vcpus": 1,
                "memory_mib": 256,
            })
    return schedule


def _errors_for_schedule(schedule: Any, triplets: int, stage: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(schedule, list) or len(schedule) != triplets * 3:
        return [f"schedule must contain exactly {triplets * 3} trial entries"]
    seen_ids: set[str] = set()
    orders: dict[int, list[str]] = {}
    for index, item in enumerate(schedule):
        if not isinstance(item, dict):
            errors.append(f"schedule[{index}] must be an object")
            continue
        trial_id = item.get("trial_id")
        if not isinstance(trial_id, str) or not trial_id or trial_id in seen_ids:
            errors.append(f"schedule[{index}] has missing or duplicate trial_id {trial_id!r}")
        seen_ids.add(trial_id)
        arm = item.get("engine")
        triplet = item.get("triplet_index", item.get("pair_index"))
        expected_triplet = index // len(ARMS) + 1
        expected_position = index % len(ARMS) + 1
        if triplet != expected_triplet:
            errors.append(
                f"schedule[{index}] breaks contiguous triplet order: expected triplet {expected_triplet}, got {triplet!r}"
            )
        if item.get("position_in_pair") != expected_position:
            errors.append(
                f"schedule[{index}] breaks ordered triplet position: expected {expected_position}, got {item.get('position_in_pair')!r}"
            )
        if arm not in ARMS:
            errors.append(f"schedule[{index}] has unknown arm {arm!r}")
            continue
        if not isinstance(triplet, int) or not 1 <= triplet <= triplets:
            errors.append(f"schedule[{index}] has invalid triplet index {triplet!r}")
            continue
        if item.get("pair_index") != triplet or item.get("triplet_index") != triplet:
            errors.append(f"schedule[{index}] pair_index and triplet_index must match")
        orders.setdefault(triplet, []).append(arm)
    if set(orders) != set(range(1, triplets + 1)):
        errors.append("schedule has missing or unexpected triplet indexes")
    for index, arms in orders.items():
        if len(arms) != 3 or set(arms) != set(ARMS):
            errors.append(f"triplet {index}: expected each of {ARMS} exactly once, got {arms}")
            continue
        group = [item for item in schedule if isinstance(item, dict) and item.get("triplet_index", item.get("pair_index")) == index]
        expected_pattern = "".join(ARM_LETTERS[arm] for arm in arms)
        for position, item in enumerate(group, start=1):
            if item.get("position_in_pair") != position:
                errors.append(f"triplet {index}: incorrect position for {item.get('trial_id')!r}")
            if item.get("pair_pattern") != expected_pattern:
                errors.append(f"triplet {index}: pair_pattern does not match ordered arms")
            if item.get("arm") != ARM_LETTERS[item.get("engine")]:
                errors.append(f"triplet {index}: arm label does not match engine identity")
    if stage == "primary" and not errors:
        counts = {order: 0 for order in itertools.permutations(ARMS)}
        for arms in orders.values():
            counts[tuple(arms)] += 1
        if set(counts.values()) != {3}:
            errors.append(f"primary schedule must contain all six orders exactly three times: {counts}")
    return errors


def trial_window_available(remaining_s: float, trial_timeout_s: int, upload_reserve_s: int) -> bool:
    return remaining_s >= float(trial_timeout_s + upload_reserve_s)


def _ratio(numerator: float | None, denominator: float | None) -> float | None:
    if numerator is None or denominator is None or denominator == 0:
        return None
    return numerator / denominator


def _validate_measurement_status(trial: dict[str, Any], tid: str, errors: list[str]) -> None:
    lifecycle = trial.get("lifecycle_accounting")
    phase = trial.get("phase_accounting")
    if not isinstance(lifecycle, dict) or not isinstance(phase, dict):
        errors.append(f"{tid}: missing accounting status objects")
        return
    required_statuses = {
        "phase_accounting": phase.get("status"),
        "outer_preparation_and_clone.memory": (lifecycle.get("outer_preparation_and_clone") or {}).get("memory_status"),
        "producer_subprocess_tree.memory_residency": (lifecycle.get("producer_subprocess_tree") or {}).get("memory_residency_status"),
        "outer_independent_verification.io": (lifecycle.get("outer_independent_verification") or {}).get("io_status"),
        "outer_teardown_and_cleanup.io": (lifecycle.get("outer_teardown_and_cleanup") or {}).get("io_status"),
    }
    for field, status in required_statuses.items():
        if not isinstance(status, str) or not status.startswith(("UNMEASURED_", "UNAVAILABLE_")):
            errors.append(f"{tid}: {field} must state why measurement is unavailable, got {status!r}")

    timing = trial.get("timing") or {}
    scope_names = (
        "outer_preparation_and_clone",
        "producer_subprocess_tree",
        "outer_independent_verification",
        "outer_teardown_and_cleanup",
    )
    scope_walls: list[float] = []
    for scope_name in scope_names:
        scope = lifecycle.get(scope_name)
        wall = scope.get("wall_ms") if isinstance(scope, dict) else None
        if not _is_finite_nonneg(wall):
            errors.append(f"{tid}: lifecycle_accounting.{scope_name}.wall_ms must be measured and non-negative")
        else:
            scope_walls.append(float(wall))
    prep = lifecycle.get("outer_preparation_and_clone") or {}
    producer = lifecycle.get("producer_subprocess_tree") or {}
    if (_is_finite_nonneg(prep.get("wall_ms")) and _is_finite_nonneg(timing.get("disk_clone_ms")) and
            abs(float(prep["wall_ms"]) - float(timing["disk_clone_ms"])) > 0.1):
        errors.append(f"{tid}: clone timing differs across lifecycle scopes")
    if (_is_finite_nonneg(producer.get("wall_ms")) and _is_finite_nonneg(timing.get("runner_subprocess_wall_ms")) and
            abs(float(producer["wall_ms"]) - float(timing["runner_subprocess_wall_ms"])) > 0.1):
        errors.append(f"{tid}: subprocess wall timing differs across lifecycle scopes")
    if len(scope_walls) == len(scope_names) and _is_finite_nonneg(timing.get("end_to_end_trial_wall_ms")):
        if sum(scope_walls) > float(timing["end_to_end_trial_wall_ms"]) + 5.0:
            errors.append(f"{tid}: sequential lifecycle wall scopes overlap or exceed end-to-end trial wall")
    completeness = lifecycle.get("accounting_completeness")
    if not isinstance(completeness, dict):
        errors.append(f"{tid}: lifecycle accounting completeness declaration is missing")
    else:
        if completeness.get("all_scopes_complete") is not False:
            errors.append(f"{tid}: all_scopes_complete must remain false while lifecycle terms are unavailable")
        unmeasured = completeness.get("unmeasured_terms")
        if not isinstance(unmeasured, list) or not unmeasured or not all(isinstance(term, str) and term for term in unmeasured):
            errors.append(f"{tid}: unmeasured lifecycle terms must be explicitly listed")


def validate_three_arm_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {"valid": False, "verdict": "REJECTED", "errors": ["bundle must be an object"], "summary": {}}
    if bundle.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION!r}")

    stage = bundle.get("qualification_stage")
    expected_competitive = stage != "diagnostic"
    if bundle.get("competitive") is not expected_competitive:
        errors.append(f"competitive must be {expected_competitive} for {stage!r}")
    if bundle.get("session_status") != "FINISHED":
        errors.append(f"session_status must be terminal FINISHED, got {bundle.get('session_status')!r}")
    expected_triplets = EXPECTED_TRIPLETS.get(stage)
    if expected_triplets is None:
        errors.append(f"unsupported qualification_stage {stage!r}")
        expected_triplets = 0
    if bundle.get("declared_pairs") != expected_triplets:
        errors.append(f"declared_pairs must equal {expected_triplets}")
    if bundle.get("declared_trials") != expected_triplets * 3:
        errors.append(f"declared_trials must equal {expected_triplets * 3}")
    if bundle.get("diagnostic_mode") is not (stage == "diagnostic"):
        errors.append("diagnostic_mode must be true only for the isolated diagnostic stage")
    if stage != "diagnostic" and bundle.get("diagnostic_memory_stat_interval_ms") is not None:
        errors.append("primary and Stage 1 cohorts must not sample diagnostic memory")
    if bundle.get("resource_contract") != {"vcpus": 1, "memory_mib": 256}:
        errors.append("resource contract must pin 1 vCPU and 256 MiB")

    pinned = bundle.get("pinned_identities")
    if isinstance(pinned, dict):
        _validate_pinned_identities(bundle, errors, competitive=True)
        if pinned.get("expensive_commit") != FROZEN_ENGINE_COMMIT or pinned.get("expensive_tree") != FROZEN_ENGINE_TREE:
            errors.append("both Expensive arms must bind to the frozen c9398b3f commit and tree")
        if pinned.get("firecracker_archive_sha256") != ARM_IDENTITIES["firecracker"]["archive_sha256"]:
            errors.append("pinned Firecracker archive SHA-256 mismatch")
        if pinned.get("firecracker_binary_sha256") != ARM_IDENTITIES["firecracker"]["binary_sha256"]:
            errors.append("pinned Firecracker executable SHA-256 mismatch")
        if pinned.get("firecracker_version") != ARM_IDENTITIES["firecracker"]["version"]:
            errors.append("pinned Firecracker version mismatch")
        reported_version = pinned.get("firecracker_reported_version")
        if not isinstance(reported_version, str) or ARM_IDENTITIES["firecracker"]["version"].lstrip("v") not in reported_version:
            errors.append("pinned Firecracker reported version does not identify v1.18.0")
        arm_ids = pinned.get("arm_identities")
        if not isinstance(arm_ids, dict) or set(arm_ids) != set(ARMS):
            errors.append("pinned_identities.arm_identities must contain exactly the three approved arms")
        else:
            for arm, expected in ARM_IDENTITIES.items():
                for key, value in expected.items():
                    if arm_ids[arm].get(key) != value:
                        errors.append(f"arm identity mismatch for {arm}.{key}")
    else:
        errors.append("pinned_identities must be an object")

    schedule = bundle.get("schedule")
    errors.extend(_errors_for_schedule(schedule, expected_triplets, stage))
    trials = bundle.get("trials")
    if not isinstance(trials, list):
        errors.append("trials must be a list")
        trials = []
    if len(trials) != expected_triplets * 3:
        errors.append("trial list must preserve every scheduled, attempted, failed, and unattempted entry")
    if isinstance(schedule, list) and isinstance(trials, list):
        expected_ids = [item.get("trial_id") for item in schedule if isinstance(item, dict)]
        observed_ids = [item.get("trial_id") for item in trials if isinstance(item, dict)]
        if observed_ids != expected_ids:
            errors.append("trial list must preserve exact contiguous pre-recorded schedule order")

    schedule_by_id = {item.get("trial_id"): item for item in schedule if isinstance(item, dict)} if isinstance(schedule, list) else {}
    trial_by_id: dict[str, dict[str, Any]] = {}
    status_counts: dict[str, int] = {}
    arm_status_counts: dict[str, dict[str, int]] = {arm: {} for arm in ARMS}
    for index, trial in enumerate(trials):
        if not isinstance(trial, dict):
            errors.append(f"trials[{index}] must be an object")
            continue
        tid = trial.get("trial_id")
        if not isinstance(tid, str) or tid in trial_by_id:
            errors.append(f"trials[{index}] has missing or duplicate trial_id {tid!r}")
            continue
        trial_by_id[tid] = trial
        planned = schedule_by_id.get(tid)
        if not planned:
            errors.append(f"{tid}: no matching pre-recorded schedule entry")
            continue
        arm = trial.get("engine")
        if arm not in ARMS or arm != planned.get("engine") or trial.get("arm") != planned.get("arm"):
            errors.append(f"{tid}: observed arm does not match scheduled arm identity")
            continue
        status = trial.get("status")
        if status not in ALLOWED_STATUSES:
            errors.append(f"{tid}: invalid status {status!r}")
            continue
        status_counts[status] = status_counts.get(status, 0) + 1
        arm_status_counts[arm][status] = arm_status_counts[arm].get(status, 0) + 1
        if (trial.get("pair_index") != planned.get("pair_index") or
                trial.get("triplet_index") != planned.get("triplet_index") or
                trial.get("pair_pattern") != planned.get("pair_pattern") or
                trial.get("position_in_pair") != planned.get("position_in_pair")):
            errors.append(f"{tid}: pair/triplet metadata differs from schedule")
        if trial.get("vcpus") != 1 or trial.get("memory_mib") != 256:
            errors.append(f"{tid}: resource contract mismatch")
        _validate_signal_classification(trial, tid, errors)
        if status == "COMPLETED":
            if trial.get("trial_execution_state") != "EXECUTED":
                errors.append(f"{tid}: COMPLETED trial requires trial_execution_state == 'EXECUTED'")
            if trial.get("exit_code") != 0:
                errors.append(f"{tid}: COMPLETED trial requires exit_code == 0, got {trial.get('exit_code')!r}")
            if stage == "diagnostic":
                samples = trial.get("diagnostic_memory_stat_samples")
                summary = trial.get("diagnostic_memory_stat_summary")
                if not isinstance(samples, list) or not samples:
                    errors.append(f"{tid}: diagnostic memory samples missing")
                if not isinstance(summary, dict) or not isinstance(summary.get("peak_anon"), int) or not isinstance(summary.get("peak_file"), int):
                    errors.append(f"{tid}: diagnostic anon/file memory summary missing")
            elif "diagnostic_memory_stat_samples" in trial or "diagnostic_memory_stat_summary" in trial:
                errors.append(f"{tid}: diagnostic memory sampling contaminated a non-diagnostic cohort")
            _validate_cgroup_and_accounting(trial, tid, errors, competitive=True)
            _validate_placement_and_cleanup(trial, tid, errors, competitive=True)
            _validate_timing(trial, tid, errors)
            timing = trial.get("timing")
            if not isinstance(timing, dict):
                timing = {}
            for field in ("end_to_end_trial_wall_ms", "runner_subprocess_wall_ms"):
                if not _is_finite_nonneg(timing.get(field)):
                    errors.append(f"{tid}: timing.{field} is required and must be finite and non-negative")
            if (_is_finite_nonneg(timing.get("end_to_end_trial_wall_ms")) and
                    _is_finite_nonneg(timing.get("runner_subprocess_wall_ms")) and
                    float(timing["end_to_end_trial_wall_ms"]) + 0.1 < float(timing["runner_subprocess_wall_ms"])):
                errors.append(f"{tid}: end_to_end_trial_wall_ms is smaller than runner_subprocess_wall_ms")
            _validate_measurement_status(trial, tid, errors)
            _validate_verification(trial, tid, errors, competitive=True,
                                   expected_input_disk_sha256=(pinned or {}).get("agent_ext4_sha256"))
            binding = trial.get("executable_binding")
            expected = (pinned or {}).get("arm_identities", {}).get(arm, {})
            if not isinstance(binding, dict):
                errors.append(f"{tid}: executable binding missing")
            elif arm == "firecracker":
                if binding.get("binary_sha256") != expected.get("binary_sha256") or binding.get("firecracker_version") != expected.get("version"):
                    errors.append(f"{tid}: Firecracker executable identity mismatch")
            elif (binding.get("binary_sha256") != expected.get("binary_sha256") or
                  binding.get("instrumentation_commit") != expected.get("instrumentation_commit") or
                  binding.get("frozen_engine_commit") != pinned.get("expensive_commit")):
                errors.append(f"{tid}: Expensive executable identity mismatch for {arm}")
        elif status == "UNATTEMPTED":
            errors.append(f"{tid}: trial was not attempted")
        elif status == "INCOMPLETE_HOLD":
            errors.append(f"{tid}: incomplete hold: {trial.get('failure_reason')}")
        elif not trial.get("failure_reason"):
            errors.append(f"{tid}: failed trial lacks failure_reason")

    if set(trial_by_id) != set(schedule_by_id):
        errors.append("observed trial IDs do not exactly match the frozen schedule")

    trials_by_triplet: dict[int, list[dict[str, Any]]] = {}
    for trial in trials:
        if isinstance(trial, dict) and isinstance(trial.get("triplet_index"), int):
            trials_by_triplet.setdefault(trial["triplet_index"], []).append(trial)
    complete_triplets: list[int] = []
    for index in range(1, expected_triplets + 1):
        group = trials_by_triplet.get(index, [])
        if len(group) != 3 or {t.get("engine") for t in group} != set(ARMS):
            errors.append(f"triplet {index}: missing or duplicate arm trial")
        elif all(t.get("status") == "COMPLETED" for t in group):
            complete_triplets.append(index)

    metric_names = (
        "end_to_end_trial_wall_ms", "runner_subprocess_wall_ms", "producer_total_wall_ms",
        "useful_work_wall_ms", "trial_host_cpu_ms", "cgroup_memory_peak_bytes",
        "trial_io_read_bytes", "trial_io_write_bytes",
    )
    statistical_triplets = complete_triplets if stage == "primary" else []
    comparisons: dict[str, list[dict[str, Any]]] = {"B_vs_A": [], "B_vs_C": [], "A_vs_C": []}
    arm_medians: dict[str, dict[str, float | None]] = {arm: {} for arm in ARMS}
    arm_distributions: dict[str, dict[str, list[float]]] = {arm: {} for arm in ARMS}
    for arm in ARMS:
        for metric in metric_names:
            values = []
            for triplet in statistical_triplets:
                trial = next(t for t in trials_by_triplet[triplet] if t.get("engine") == arm)
                part = "accounting" if metric in ("trial_host_cpu_ms", "cgroup_memory_peak_bytes", "trial_io_read_bytes", "trial_io_write_bytes") else "timing"
                value = (trial.get(part) or {}).get(metric)
                if _is_finite_nonneg(value):
                    values.append(float(value))
            arm_medians[arm][metric] = statistics.median(values) if values else None
            arm_distributions[arm][metric] = values
    for triplet in statistical_triplets:
        group = {t["engine"]: t for t in trials_by_triplet[triplet]}
        for name, left, right in (("B_vs_A", "expensive_optimized", "expensive_original"),
                                  ("B_vs_C", "expensive_optimized", "firecracker"),
                                  ("A_vs_C", "expensive_original", "firecracker")):
            record: dict[str, Any] = {"triplet_index": triplet}
            for metric in metric_names:
                def get_value(arm: str) -> float | None:
                    part = "accounting" if metric in ("trial_host_cpu_ms", "cgroup_memory_peak_bytes", "trial_io_read_bytes", "trial_io_write_bytes") else "timing"
                    value = (group[arm].get(part) or {}).get(metric)
                    return float(value) if _is_finite_nonneg(value) else None
                left_value, right_value = get_value(left), get_value(right)
                record[metric] = {"left": left_value, "right": right_value,
                                  "difference": left_value - right_value if left_value is not None and right_value is not None else None,
                                  "ratio": _ratio(left_value, right_value)}
            comparisons[name].append(record)

    paired_statistics: dict[str, dict[str, dict[str, Any]]] = {}
    for comparison_name, rows in comparisons.items():
        paired_statistics[comparison_name] = {}
        for metric in metric_names:
            differences = [row[metric]["difference"] for row in rows if row[metric]["difference"] is not None]
            paired_statistics[comparison_name][metric] = {
                "n": len(differences),
                "median_difference": statistics.median(differences) if differences else None,
                "differences": differences,
                "wins_left_lower": sum(value < 0 for value in differences),
                "wins_right_lower": sum(value > 0 for value in differences),
                "ties": sum(value == 0 for value in differences),
            }

    if len(complete_triplets) != expected_triplets:
        errors.append(f"only {len(complete_triplets)}/{expected_triplets} complete triplets")
    valid = not errors
    verdict = (
        "DIAGNOSTIC_VALID_NONCOMPETITIVE" if stage == "diagnostic" else
        "STAGE1_INTEGRATION_VALID" if stage == "stage1" else
        "THREE_ARM_VALID"
    ) if valid else ("INCOMPLETE_HOLD" if any(t.get("status") == "INCOMPLETE_HOLD" for t in trials if isinstance(t, dict)) else "REJECTED")
    return {
        "valid": valid,
        "competitive": expected_competitive,
        "verdict": verdict,
        "errors": errors,
        "summary": {
            "schema_version": SCHEMA_VERSION,
            "qualification_stage": stage,
            "declared_triplets": expected_triplets,
            "scheduled_trials": expected_triplets * 3,
            "observed_trials": len(trials),
            "complete_triplets": len(complete_triplets),
            "status_counts": status_counts,
            "arm_status_counts": arm_status_counts,
            "statistical_role": "PRIMARY_COMPETITIVE" if stage == "primary" else "NONCOMPETITIVE_DIAGNOSTIC_EXCLUDED" if stage == "diagnostic" else "INTEGRATION_ONLY",
            "arm_medians_completed_triplets": arm_medians if stage == "primary" else None,
            "arm_distributions_completed_triplets": arm_distributions if stage == "primary" else None,
            "paired_comparisons": comparisons if stage == "primary" else {name: [] for name in comparisons},
            "paired_statistics": paired_statistics if stage == "primary" else {},
            "economic_superiority_claim": "NOT_COMPUTED",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Frontier XII three-arm triplet evidence")
    parser.add_argument("bundle_path", type=Path)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    bundle = json.loads(args.bundle_path.read_text(encoding="utf-8"))
    report = validate_three_arm_bundle(bundle)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
