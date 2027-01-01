#!/usr/bin/env python3
"""Frontier XIII.1 stage schedules and independent evidence validator."""
from __future__ import annotations

import argparse
import copy
import itertools
import json
import random
import statistics
import sys
from pathlib import Path
from typing import Any

from validator import (
    ALLOWED_STATUSES,

    HEX64_RE,
    _is_finite_nonneg,
    _validate_cgroup_and_accounting,
    _validate_placement_and_cleanup,
    _validate_signal_classification,
    _validate_timing,
    _validate_verification,

)

SCHEMA_VERSION = "frontierxiii1-three-arm-v1"
PRIMARY_ARMS = ("expensive_original", "expensive_optimized", "firecracker")
DIAGNOSTIC_ARMS = ("profile_baseline", "optimized_physical_profiled", "optimized_auto_profiled")
ARMS = PRIMARY_ARMS
ARM_LETTERS = {"expensive_original": "A", "expensive_optimized": "B", "firecracker": "C"}
DIAGNOSTIC_ARM_LETTERS = {"profile_baseline": "A", "optimized_physical_profiled": "B", "optimized_auto_profiled": "C"}
EXPECTED_TRIPLETS = {"stage1": 1, "primary": 18, "diagnostic": 3}
TOTAL_TRIALS = 66

PRIMARY_IDENTITIES = {
    "expensive_original": {
        "binary_sha256": "39acf0b8c7126d07647d0880619d85fd1524f633fdb004e694ca7338f9a9fa17",
        "source_instrumentation_commit": "1d9a990e6290f3fa3bf346d078b80a054acdb540",
    },
    "expensive_optimized": {
        "binary_sha256": "e1c15097bb470731621f1fe950b148db17d9fb56ccc62c4de147d8cecf488ac6",
        "source_commit": "dab8657660b73e9d647eea1b1bff23207baa7531",
        "tree": "c657b14f485c16a4cccc17bd123b63c5f877e9dd",
    },
    "firecracker": {
        "archive_sha256": "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd",
        "binary_sha256": "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba",
        "version": "v1.18.0",
    },
}
DIAGNOSTIC_IDENTITIES = {
    "profile_baseline": {
        "binary_sha256": "72e29711df9d0f22d5e4fd170fd50f493b6848814bb52357ae9f22546d730ebd",
        "source_instrumentation_commit": "3e2f8fffaf44b5a39fa568976ed3d0f8f4c0b43f",
    },
    "optimized_physical_profiled": PRIMARY_IDENTITIES["expensive_optimized"],
    "optimized_auto_profiled": PRIMARY_IDENTITIES["expensive_optimized"],
}
ARM_IDENTITIES = PRIMARY_IDENTITIES

ARM_CONFIGS = {
    "expensive_original": {
        "config_id": "primary_xii1_coding_agent_eval",
        "binary_identity": "expensive_original",
        "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": None, "EXPENSIVE_PROFILE_PHASE": None},
    },
    "expensive_optimized": {
        "config_id": "primary_xiii1_optimized",
        "binary_identity": "expensive_optimized",
        "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": "physical", "EXPENSIVE_PROFILE_PHASE": None},
    },
    "firecracker": {
        "config_id": "firecracker_v1_18_0",
        "binary_identity": "firecracker",
        "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": None, "EXPENSIVE_PROFILE_PHASE": None},
    },
}
DIAGNOSTIC_CONFIGS = {
    "profile_baseline": {
        "config_id": "diagnostic_profile_baseline",
        "binary_identity": "profile_baseline",
        "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": None, "EXPENSIVE_PROFILE_PHASE": "1"},
    },
    "optimized_physical_profiled": {
        "config_id": "diagnostic_optimized_physical_profiled",
        "binary_identity": "optimized_physical_profiled",
        "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": "physical", "EXPENSIVE_PROFILE_PHASE": "1"},
    },
    "optimized_auto_profiled": {
        "config_id": "diagnostic_optimized_auto_profiled",
        "binary_identity": "optimized_auto_profiled",
        "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": "auto", "EXPENSIVE_PROFILE_PHASE": "1"},
    },
}
DIAGNOSTIC_ORDERS = (
    ("profile_baseline", "optimized_physical_profiled", "optimized_auto_profiled"),
    ("optimized_physical_profiled", "optimized_auto_profiled", "profile_baseline"),
    ("optimized_auto_profiled", "profile_baseline", "optimized_physical_profiled"),
)


def arms_for_stage(stage: str) -> tuple[str, str, str]:
    return DIAGNOSTIC_ARMS if stage == "diagnostic" else PRIMARY_ARMS


def configs_for_stage(stage: str) -> dict[str, dict[str, Any]]:
    return DIAGNOSTIC_CONFIGS if stage == "diagnostic" else ARM_CONFIGS


def identities_for_stage(stage: str) -> dict[str, dict[str, Any]]:
    return DIAGNOSTIC_IDENTITIES if stage == "diagnostic" else PRIMARY_IDENTITIES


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
    arms = arms_for_stage(stage)
    letters = DIAGNOSTIC_ARM_LETTERS if stage == "diagnostic" else ARM_LETTERS
    configs = configs_for_stage(stage)
    permutations = list(itertools.permutations(arms))
    if stage == "stage1":
        orders = [("expensive_original", "expensive_optimized", "firecracker")]
    elif stage == "primary":
        orders = [order for order in permutations for _ in range(3)]
        random.Random(seed).shuffle(orders)
    else:
        orders = list(DIAGNOSTIC_ORDERS)

    schedule: list[dict[str, Any]] = []
    seq = 0
    for triplet_index, order in enumerate(orders, start=1):
        pattern = "".join(letters[arm] for arm in order)
        for position, arm in enumerate(order, start=1):
            seq += 1
            config = configs[arm]
            schedule.append({
                "trial_id": f"triplet_{triplet_index:02d}_{arm}_trial_{seq:02d}",
                "pair_index": triplet_index,
                "triplet_index": triplet_index,
                "position_in_pair": position,
                "pair_pattern": pattern,
                "engine": arm,
                "arm": letters[arm],
                "config_id": config["config_id"],
                "binary_identity": config["binary_identity"],
                "environment": copy.deepcopy(config["environment"]),
                "vcpus": 1,
                "memory_mib": 256,
            })
    return schedule


def _errors_for_schedule(schedule: Any, triplets: int, stage: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(schedule, list) or len(schedule) != triplets * 3:
        return [f"schedule must contain exactly {triplets * 3} trial entries"]
    arms = arms_for_stage(stage)
    letters = DIAGNOSTIC_ARM_LETTERS if stage == "diagnostic" else ARM_LETTERS
    configs = configs_for_stage(stage)
    expected_orders = {
        "stage1": [("expensive_original", "expensive_optimized", "firecracker")],
        "diagnostic": list(DIAGNOSTIC_ORDERS),
    }.get(stage)
    seen_ids: set[str] = set()
    orders: dict[int, list[str]] = {}
    for index, item in enumerate(schedule):
        if not isinstance(item, dict):
            errors.append(f"schedule[{index}] must be an object")
            continue
        trial_id = item.get("trial_id")
        if not isinstance(trial_id, str) or not trial_id or trial_id in seen_ids:
            errors.append(f"schedule[{index}] has missing or duplicate trial_id {trial_id!r}")
        else:
            seen_ids.add(trial_id)
        arm = item.get("engine")
        triplet = item.get("triplet_index", item.get("pair_index"))
        expected_triplet = index // len(arms) + 1
        expected_position = index % len(arms) + 1
        if triplet != expected_triplet:
            errors.append(f"schedule[{index}] breaks contiguous triplet order: expected triplet {expected_triplet}, got {triplet!r}")
        if item.get("position_in_pair") != expected_position:
            errors.append(f"schedule[{index}] breaks ordered triplet position: expected {expected_position}, got {item.get('position_in_pair')!r}")
        if arm not in arms:
            errors.append(f"schedule[{index}] has unknown {stage} arm {arm!r}")
            continue
        if not isinstance(triplet, int) or not 1 <= triplet <= triplets:
            errors.append(f"schedule[{index}] has invalid triplet index {triplet!r}")
            continue
        if item.get("pair_index") != triplet or item.get("triplet_index") != triplet:
            errors.append(f"schedule[{index}] pair_index and triplet_index must match")
        config = configs[arm]
        for key in ("config_id", "binary_identity", "environment"):
            if item.get(key) != (config["environment"] if key == "environment" else config[key]):
                errors.append(f"schedule[{index}] {key} does not match the bound {arm} config")
        orders.setdefault(triplet, []).append(arm)
    if set(orders) != set(range(1, triplets + 1)):
        errors.append("schedule has missing or unexpected triplet indexes")
    ordered_groups: list[tuple[str, ...]] = []
    for index in range(1, triplets + 1):
        group = [item for item in schedule if isinstance(item, dict) and item.get("triplet_index", item.get("pair_index")) == index]
        group_arms = tuple(item.get("engine") for item in group)
        ordered_groups.append(group_arms)
        if len(group) != 3 or set(group_arms) != set(arms):
            errors.append(f"triplet {index}: expected each of {arms} exactly once, got {group_arms}")
            continue
        expected_pattern = "".join(letters[arm] for arm in group_arms)
        for position, item in enumerate(group, start=1):
            if item.get("position_in_pair") != position:
                errors.append(f"triplet {index}: incorrect position for {item.get('trial_id')!r}")
            if item.get("pair_pattern") != expected_pattern:
                errors.append(f"triplet {index}: pair_pattern does not match ordered arms")
            if item.get("arm") != letters[item.get("engine")]:
                errors.append(f"triplet {index}: arm label does not match engine identity")
    if stage == "primary" and not errors:
        counts = {order: 0 for order in itertools.permutations(arms)}
        for order in ordered_groups:
            counts[order] += 1
        if set(counts.values()) != {3}:
            errors.append(f"primary schedule must contain all six orders exactly three times: {counts}")
    if expected_orders is not None and ordered_groups != expected_orders:
        errors.append(f"{stage} schedule order differs from its fixed pre-recorded order")
    return errors


def validate_schedule(schedule: Any, *, stage: str) -> list[str]:
    expected = EXPECTED_TRIPLETS.get(stage) if isinstance(stage, str) else None
    if expected is None:
        return [f"unsupported qualification_stage {stage!r}"]
    return _errors_for_schedule(schedule, expected, stage)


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
        "outer_independent_verification.io": (lifecycle.get("outer_independent_verification") or {}).get("io_status"),
        "outer_teardown_and_cleanup.io": (lifecycle.get("outer_teardown_and_cleanup") or {}).get("io_status"),
    }
    for field, status in required_statuses.items():
        if not isinstance(status, str) or not status.startswith(("UNMEASURED_", "UNAVAILABLE_")):
            errors.append(f"{tid}: {field} must state why measurement is unavailable, got {status!r}")
    producer_tree = lifecycle.get("producer_subprocess_tree") or {}
    mem_res_status = producer_tree.get("memory_residency_status")
    mem_res_bytes = producer_tree.get("memory_residency_byte_seconds")
    cg_v2 = trial.get("cgroup_v2")
    if mem_res_status == "MEASURED_CGROUP_V2_MEMORY_CURRENT_TRAPEZOID":
        if not (_is_finite_nonneg(mem_res_bytes) and isinstance(cg_v2, dict) and cg_v2.get("hierarchy_verified") is True):
            errors.append(
                f"{tid}: producer_subprocess_tree.memory_residency_status claims measured trapezoid "
                "without verified hierarchical cgroup_v2 residency"
            )
    elif not isinstance(mem_res_status, str) or not mem_res_status.startswith(("UNMEASURED_", "UNAVAILABLE_")):
        errors.append(
            f"{tid}: producer_subprocess_tree.memory_residency must state why measurement is unavailable, got {mem_res_status!r}"
        )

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
    valid_stage = isinstance(stage, str) and stage in EXPECTED_TRIPLETS
    expected_competitive = stage != "diagnostic"
    if bundle.get("competitive") is not expected_competitive:
        errors.append(f"competitive must be {expected_competitive} for {stage!r}")
    if bundle.get("session_status") != "FINISHED":
        errors.append(f"session_status must be terminal FINISHED, got {bundle.get('session_status')!r}")
    expected_triplets = EXPECTED_TRIPLETS.get(stage) if valid_stage else None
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
    if stage == "diagnostic":
        interval = bundle.get("diagnostic_memory_stat_interval_ms")
        if not isinstance(interval, int) or isinstance(interval, bool) or interval < 10:
            errors.append("diagnostic memory.stat sampling interval must be an integer >= 10 ms")
    if bundle.get("study_expected_trials_total") != TOTAL_TRIALS:
        errors.append(f"study_expected_trials_total must be {TOTAL_TRIALS}")
    if valid_stage and bundle.get("arm_configurations") != configs_for_stage(stage):
        errors.append("arm_configurations differ from the versioned stage configuration contract")
    if bundle.get("resource_contract") != {"vcpus": 1, "memory_mib": 256}:
        errors.append("resource contract must pin 1 vCPU and 256 MiB")

    pinned = bundle.get("pinned_identities")
    stage_arms = arms_for_stage(stage) if valid_stage else PRIMARY_ARMS
    expected_arm_identities = identities_for_stage(stage) if valid_stage else {}
    if isinstance(pinned, dict):
        allowed_pinned_keys = {
            "kernel_sha256", "initramfs_sha256", "agent_ext4_sha256", "repo_tar_sha256", "arm_identities",
        }
        if stage != "diagnostic":
            allowed_pinned_keys.update({
                "firecracker_version", "firecracker_archive_sha256", "firecracker_binary_sha256",
                "firecracker_reported_version",
            })
        if set(pinned) != allowed_pinned_keys:
            errors.append(f"pinned_identities keys must be exactly {sorted(allowed_pinned_keys)}")
        for key in ("kernel_sha256", "initramfs_sha256", "agent_ext4_sha256", "repo_tar_sha256"):
            value = pinned.get(key)
            if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
                errors.append(f"pinned_identities.{key} must be a 64-char lowercase SHA-256")
        arm_ids = pinned.get("arm_identities")
        if not isinstance(arm_ids, dict) or set(arm_ids) != set(stage_arms):
            errors.append(f"pinned_identities.arm_identities must contain exactly {stage_arms}")
        else:
            for arm, expected in expected_arm_identities.items():
                if arm_ids.get(arm) != expected:
                    errors.append(f"arm identity mismatch for {arm}")
        if stage != "diagnostic":
            fc = PRIMARY_IDENTITIES["firecracker"]
            for key, value in (("firecracker_archive_sha256", fc["archive_sha256"]),
                                ("firecracker_binary_sha256", fc["binary_sha256"]),
                                ("firecracker_version", fc["version"])):
                if pinned.get(key) != value:
                    errors.append(f"pinned {key} mismatch")
            reported = pinned.get("firecracker_reported_version")
            if not isinstance(reported, str) or fc["version"].lstrip("v") not in reported:
                errors.append("pinned Firecracker reported version does not identify v1.18.0")
    else:
        errors.append("pinned_identities must be an object")

    schedule = bundle.get("schedule")
    if valid_stage:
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

    schedule_by_id: dict[str, dict[str, Any]] = {}
    if isinstance(schedule, list):
        for item in schedule:
            if isinstance(item, dict) and isinstance(item.get("trial_id"), str):
                schedule_by_id[item["trial_id"]] = item
    trial_by_id: dict[str, dict[str, Any]] = {}
    status_counts: dict[str, int] = {}
    arm_status_counts: dict[str, dict[str, int]] = {arm: {} for arm in stage_arms}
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
        if arm not in stage_arms or arm != planned.get("engine") or trial.get("arm") != planned.get("arm"):
            errors.append(f"{tid}: observed arm does not match scheduled arm identity")
            continue
        for key in ("config_id", "binary_identity", "environment"):
            if trial.get(key) != planned.get(key):
                errors.append(f"{tid}: observed {key} differs from pre-recorded schedule")
        status = trial.get("status")
        if not isinstance(status, str) or status not in ALLOWED_STATUSES:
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
        if trial.get("trial_execution_state") == "EXECUTED":
            binding = trial.get("executable_binding")
            expected = (pinned or {}).get("arm_identities", {}).get(arm, {})
            if not isinstance(binding, dict):
                errors.append(f"{tid}: executed trial is missing executable binding")
            elif (binding.get("binary_sha256") != expected.get("binary_sha256") or
                  binding.get("identity") != expected or
                  binding.get("config_id") != planned.get("config_id") or
                  binding.get("environment") != planned.get("environment")):
                errors.append(f"{tid}: executable/config identity mismatch for {arm}")
            elif arm != "firecracker" and binding.get("retain_work_disk_env_set") is not True:
                errors.append(f"{tid}: Expensive arm must bind retained work-disk persistence instrumentation")
            if isinstance(binding, dict) and arm == "firecracker":
                if binding.get("firecracker_version") != PRIMARY_IDENTITIES["firecracker"]["version"]:
                    errors.append(f"{tid}: Firecracker executable version mismatch")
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
        if len(group) != 3 or {t.get("engine") for t in group} != set(stage_arms):
            errors.append(f"triplet {index}: missing or duplicate arm trial")
        elif all(t.get("status") == "COMPLETED" for t in group):
            complete_triplets.append(index)

    metric_names = (
        "end_to_end_trial_wall_ms", "runner_subprocess_wall_ms", "producer_total_wall_ms",
        "useful_work_wall_ms", "trial_host_cpu_ms", "cgroup_memory_peak_bytes",
        "trial_io_read_bytes", "trial_io_write_bytes",
        "xiv1_trial_root_cpu_ms", "xiv1_producer_cpu_ms",
        "xiv1_trial_root_memory_peak_bytes", "xiv1_producer_memory_peak_bytes",
        "xiv1_trial_root_memory_residency_mib_s", "xiv1_producer_memory_residency_mib_s",
        "xiv1_trial_root_io_read_bytes", "xiv1_trial_root_io_write_bytes",
        "xiv1_producer_io_read_bytes", "xiv1_producer_io_write_bytes",
        "xiv1_memory_sample_coverage_ratio", "xiv1_producer_memory_sample_coverage_ratio",
        "xiv1_memory_sampling_overhead_ms", "xiv1_sampling_overhead_ratio",
        "xiv1_sampling_observer_wall_ms", "xiv1_sampling_sample_count",
    )
    statistical_triplets = complete_triplets if stage == "primary" else []
    comparisons: dict[str, list[dict[str, Any]]] = {"B_vs_A": [], "B_vs_C": [], "A_vs_C": []}
    arm_medians: dict[str, dict[str, float | None]] = {arm: {} for arm in stage_arms}
    arm_distributions: dict[str, dict[str, list[float]]] = {arm: {} for arm in stage_arms}
    for arm in stage_arms:
        for metric in metric_names:
            values = []
            for triplet in statistical_triplets:
                trial = next(t for t in trials_by_triplet[triplet] if t.get("engine") == arm)
                part = (
                    "accounting" if metric in ("trial_host_cpu_ms", "cgroup_memory_peak_bytes", "trial_io_read_bytes", "trial_io_write_bytes")
                    else "frontier_xiv1_metrics" if metric.startswith("xiv1_")
                    else "timing"
                )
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
                    part = (
                        "accounting" if metric in ("trial_host_cpu_ms", "cgroup_memory_peak_bytes", "trial_io_read_bytes", "trial_io_write_bytes")
                        else "frontier_xiv1_metrics" if metric.startswith("xiv1_")
                        else "timing"
                    )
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
            "study_expected_trials_total": TOTAL_TRIALS,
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
