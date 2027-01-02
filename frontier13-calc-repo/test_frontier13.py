#!/usr/bin/env python3
"""Portable contract tests for Frontier XIII.1 triplets and runner entry."""
from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from three_arm_contract import (  # noqa: E402
    ARM_CONFIGS,
    ARM_IDENTITIES,
    DIAGNOSTIC_ARM_LETTERS,
    DIAGNOSTIC_CONFIGS,
    DIAGNOSTIC_IDENTITIES,
    DIAGNOSTIC_ORDERS,
    EXPECTED_TRIPLETS,
    PRIMARY_ARMS,
    SCHEMA_VERSION,
    TOTAL_TRIALS,
    arms_for_stage,
    build_three_arm_schedule,
    configs_for_stage,
    identities_for_stage,
    validate_three_arm_bundle,
    verify_firecracker_identity,
)

ASSET_IDENTITIES = {
    "kernel_sha256": "01" * 32,
    "initramfs_sha256": "02" * 32,
    "agent_ext4_sha256": "03" * 32,
    "repo_tar_sha256": "04" * 32,
}


def _trial(item: dict, stage: str, status: str = "COMPLETED") -> dict:
    engine = item["engine"]
    phases = {
        "provision_to_ready_ms": 140.0, "extract_ms": 12.0,
        "compile_and_initial_test_ms": 210.0, "edit_recompile_and_verify_ms": 235.0,
        "simulated_model_idle_ms": 250.2, "snapshot_create_ms": 48.0,
        "restore_ms": 24.0, "restore_to_first_cmd_ms": 18.0,
        "followup_verify_ms": 19.0, "destroy_ms": 15.0,
    }
    useful = sum(phases[k] for k in (
        "extract_ms", "compile_and_initial_test_ms", "edit_recompile_and_verify_ms",
        "restore_to_first_cmd_ms", "followup_verify_ms",
    ))
    identity = identities_for_stage(stage)[engine]
    is_firecracker = engine == "firecracker"
    independent = {
        "trial_id": item["trial_id"], "engine": engine, "status": "VERIFIED", "verified": True,
        "method": "independent_debugfs_cat", "disk_path_checked": f"/tmp/{item['trial_id']}.ext4",
        "disk_sha256": "05" * 32, "input_disk_sha256": ASSET_IDENTITIES["agent_ext4_sha256"],
        "disk_mutated_from_input": True, "checked_fs_path": "/workspace/final_state.txt",
        "command": ["debugfs", "-R", "cat /workspace/final_state.txt"], "exit_code": 0,
        "stdout": "AGENT_PERSIST_MARKER_OK", "stderr": "", "marker_expected": "AGENT_PERSIST_MARKER_OK",
        "marker_matched": True, "elapsed_ms": 2.0,
    }
    trial = {
        **item,
        "status": status,
        "trial_execution_state": "EXECUTED",
        "failure_reason": None if status == "COMPLETED" else "controlled failure preserved",
        "exit_code": 0 if status == "COMPLETED" else 1,
        "vcpus": 1,
        "memory_mib": 256,
        "cgroup_verification": {
            "parent_verified": True, "child_verified": True, "verified": True,
            "parent_subtree_control": ["cpu", "io", "memory"],
            "child_controllers": ["cpu", "io", "memory"],
        },
        "accounting": {
            "scope": "whole_trial", "source": "cgroup_v2", "cgroup_v2_verified": True,
            "controllers_verified": ["cpu", "io", "memory"], "accounting_complete": True,
            "cgroup_substituted": False, "missing_fields": [], "trial_host_cpu_ms": 412.5,
            "trial_cpu_user_ms": 340.0, "trial_cpu_sys_ms": 72.5,
            "cgroup_memory_peak_bytes": 117440512, "trial_io_read_bytes": 8388608,
            "trial_io_write_bytes": 4194304, "cgroup_memory_events": {"oom": 0, "oom_kill": 0},
        },
        "phase_accounting": {
            "useful_work_cpu_ms": None, "useful_work_io_read_bytes": None,
            "useful_work_io_write_bytes": None, "status": "UNMEASURED_FROZEN_BINARY",
        },
        "timing": {
            "disk_clone_ms": 6.4, "runner_subprocess_wall_ms": 1008.0,
            "producer_total_wall_ms": 1000.0, "end_to_end_trial_wall_ms": 1030.0,
            **phases, "useful_work_wall_ms": useful, "lifecycle_overhead_wall_ms": 227.0,
        },
        "steps": [
            {"step": "extract_repo", "elapsed_ms": 12.0, "ok": True, "output": "calc.c calc.h main.c"},
            {"step": "compile_and_initial_test", "elapsed_ms": 210.0, "ok": True, "output": "FAIL pow(3,4)=3 TESTS_FAIL:1 EXIT=1"},
            {"step": "edit_recompile_verify", "elapsed_ms": 235.0, "ok": True, "output": "TESTS_PASS:3/3"},
            {"step": "restored_first_cmd", "elapsed_ms": 18.0, "ok": True, "output": "CALC_OUT:81"},
            {"step": "followup_verify", "elapsed_ms": 19.0, "ok": True, "output": "TESTS_PASS:3/3 AGENT_PERSIST_MARKER_OK"},
        ],
        "verification": {
            "expected_initial_test_failure_observed": True, "harness_failure": False,
            "all_five_steps_verified": True, "host_disk_persisted": True,
            "guest_path_observed": "/usr/bin:/bin" if is_firecracker else None,
            "guest_path_verification": {
                "mode": "observed_guest_preflight" if is_firecracker else "frozen_binary_explicit_gcc_path",
                "guest_path": "/usr/bin:/bin" if is_firecracker else None,
                "fixture_preflight_ok": True if is_firecracker else None,
            },
            "host_disk_persistence_verification": {
                "method": "independent_debugfs_cat_workspace_final_state_txt",
                "producer_reported": True, "producer_verification": {"producer_reported": True},
                "independent_verification": independent,
            },
        },
        "executable_binding": {
            "binary_sha256": identity["binary_sha256"],
            "identity": copy.deepcopy(identity),
            "config_id": item["config_id"],
            "environment": copy.deepcopy(item["environment"]),
            "retain_work_disk_env_set": True,
            **({"firecracker_version": identity["version"]} if is_firecracker else {}),
        },
        "placement": {
            "placed": True, "method": "direct_write", "in_cgroup_procs": True,
            "proc_cgroup_match": True, "final_errno": None, "placement_elapsed_ms": 1.2,
        },
        "cleanup": {
            "cleanup_confirmed": True, "cleanup_method": "clean_exit", "process_group_empty": True,
            "remaining_pids": [], "cgroup_read_error": None, "cleanup_elapsed_ms": 0.4,
        },
        "lifecycle_accounting": {
            "outer_preparation_and_clone": {
                "wall_ms": 6.4, "cpu_ms": 1.0, "io_read_bytes": 0, "io_write_bytes": 0,
                "memory_peak_bytes": None, "memory_status": "UNAVAILABLE_SHARED_RUNNER_PROCESS",
            },
            "producer_subprocess_tree": {
                "wall_ms": 1008.0, "cpu_ms": 412.5, "io_read_bytes": 8388608,
                "io_write_bytes": 4194304, "memory_peak_is_residency_time": False,
                "memory_residency_byte_seconds": None, "memory_residency_status": "UNAVAILABLE_NOT_SAMPLED",
            },
            "outer_independent_verification": {
                "wall_ms": 2.0, "cpu_ms": 1.0, "io_read_bytes": None, "io_write_bytes": None,
                "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP",
            },
            "outer_teardown_and_cleanup": {
                "wall_ms": 0.4, "cpu_ms": 1.0, "io_read_bytes": None, "io_write_bytes": None,
                "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP",
            },
            "accounting_completeness": {
                "all_scopes_complete": False, "producer_cgroup_complete": True,
                "unmeasured_terms": ["useful_work_cpu_ms"],
            },
            "composite_cost_usd": None,
        },
    }
    if stage == "diagnostic":
        trial["diagnostic_memory_stat_samples"] = [{"anon": 1024, "file": 2048}]
        trial["diagnostic_memory_stat_summary"] = {"sample_count": 1, "peak_anon": 1024, "peak_file": 2048}
    return trial


def make_bundle(stage: str = "stage1") -> dict:
    triplets = EXPECTED_TRIPLETS[stage]
    schedule = build_three_arm_schedule(triplets, stage=stage)
    pinned = {**ASSET_IDENTITIES, "arm_identities": copy.deepcopy(identities_for_stage(stage))}
    if stage != "diagnostic":
        fc = ARM_IDENTITIES["firecracker"]
        pinned.update({
            "firecracker_version": fc["version"],
            "firecracker_archive_sha256": fc["archive_sha256"],
            "firecracker_binary_sha256": fc["binary_sha256"],
            "firecracker_reported_version": "Firecracker v1.18.0",
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "qualification_stage": stage,
        "session_status": "FINISHED",
        "competitive": stage != "diagnostic",
        "diagnostic_mode": stage == "diagnostic",
        "diagnostic_memory_stat_interval_ms": 25 if stage == "diagnostic" else None,
        "expensive_retain_work_disk": True,
        "arm_configurations": copy.deepcopy(configs_for_stage(stage)),
        "study_expected_trials_total": TOTAL_TRIALS,
        "declared_pairs": triplets,
        "declared_trials": triplets * 3,
        "resource_contract": {"vcpus": 1, "memory_mib": 256},
        "pinned_identities": pinned,
        "schedule": schedule,
        "trials": [_trial(item, stage) for item in schedule],
    }


class FrontierXIII1ContractTests(unittest.TestCase):
    def test_pinned_identities_are_exact_and_do_not_invent_source_ids(self) -> None:
        self.assertEqual(ARM_IDENTITIES["expensive_original"], {
            "binary_sha256": "e1c15097bb470731621f1fe950b148db17d9fb56ccc62c4de147d8cecf488ac6",
            "source_commit": "dab8657660b73e9d647eea1b1bff23207baa7531",
            "tree": "c657b14f485c16a4cccc17bd123b63c5f877e9dd",
            "release_tag": "qualification-xiii.1-dab86576",
            "release_asset": "coding_agent_eval-optimized",
        })
        self.assertEqual(ARM_IDENTITIES["expensive_optimized"], {
            "binary_sha256": "f8effd2b4087d01991e272d9537540bc66cba38fbe22df52d7cc2b73833d3002",
            "source_commit": "42bbc398ce147a800e6d11cb8216f8002b27b0a1",
            "tree": "476ee27580881b3cc102b3e76840829826daaea8",
            "release_tag": "qualification-xiv.1-42bbc398",
            "release_asset": "coding_agent_eval",
        })
        self.assertNotIn("frozen_engine_commit", ARM_IDENTITIES["expensive_original"])
        self.assertEqual(DIAGNOSTIC_IDENTITIES["profile_baseline"], {
            "binary_sha256": "72e29711df9d0f22d5e4fd170fd50f493b6848814bb52357ae9f22546d730ebd",
            "source_instrumentation_commit": "3e2f8fffaf44b5a39fa568976ed3d0f8f4c0b43f",
            "release_tag": "qualification-xiii.1-dab86576",
            "release_asset": "coding_agent_eval-profiling-only",
        })
        self.assertEqual(DIAGNOSTIC_IDENTITIES["optimized_physical_profiled"], ARM_IDENTITIES["expensive_optimized"])
        self.assertEqual(DIAGNOSTIC_IDENTITIES["optimized_auto_profiled"], ARM_IDENTITIES["expensive_optimized"])
        fc = ARM_IDENTITIES["firecracker"]
        self.assertNotEqual(fc["archive_sha256"], fc["binary_sha256"])
        verify_firecracker_identity(fc["archive_sha256"], fc["binary_sha256"], "Firecracker v1.18.0")

    def test_all_stage_counts_primary_permutations_and_total_trials(self) -> None:
        stage1 = build_three_arm_schedule(1, stage="stage1")
        primary = build_three_arm_schedule(18, stage="primary")
        diagnostic = build_three_arm_schedule(3, stage="diagnostic")
        self.assertEqual([len(stage1), len(primary), len(diagnostic)], [3, 54, 9])
        self.assertEqual(sum((len(stage1), len(primary), len(diagnostic))), TOTAL_TRIALS)
        orders = [tuple(row["engine"] for row in primary[i:i + 3]) for i in range(0, len(primary), 3)]
        expected = {order: 3 for order in set(__import__("itertools").permutations(PRIMARY_ARMS))}
        self.assertEqual({order: orders.count(order) for order in expected}, expected)
        self.assertEqual([row["engine"] for row in stage1], list(PRIMARY_ARMS))

    def test_diagnostic_orders_are_explicit_cyclic_and_position_balanced(self) -> None:
        schedule = build_three_arm_schedule(3, stage="diagnostic")
        orders = [tuple(row["engine"] for row in schedule[i:i + 3]) for i in range(0, 9, 3)]
        self.assertEqual(tuple(orders), DIAGNOSTIC_ORDERS)
        for triplet_index, order in enumerate(DIAGNOSTIC_ORDERS, start=1):
            group = [row for row in schedule if row["triplet_index"] == triplet_index]
            self.assertEqual(tuple(row["engine"] for row in group), order)
            self.assertEqual([row["position_in_pair"] for row in group], [1, 2, 3])
            self.assertEqual([row["arm"] for row in group], [DIAGNOSTIC_ARM_LETTERS[arm] for arm in order])
        for arm in DIAGNOSTIC_ARM_LETTERS:
            for position in (1, 2, 3):
                self.assertEqual(sum(row["engine"] == arm and row["position_in_pair"] == position for row in schedule), 1)

    def test_primary_runtime_config_does_not_leak_b_only_settings_to_a(self) -> None:
        self.assertEqual(ARM_CONFIGS["expensive_original"]["environment"], {
            "EXPENSIVE_WORK_DISK_COPY_MODE": "physical", "EXPENSIVE_PROFILE_PHASE": None,
        })
        self.assertEqual(ARM_CONFIGS["expensive_optimized"]["environment"], {
            "EXPENSIVE_WORK_DISK_COPY_MODE": "physical", "EXPENSIVE_PROFILE_PHASE": None,
        })
        self.assertEqual(DIAGNOSTIC_CONFIGS["profile_baseline"]["environment"], {
            "EXPENSIVE_WORK_DISK_COPY_MODE": None, "EXPENSIVE_PROFILE_PHASE": "1",
        })
        self.assertEqual(DIAGNOSTIC_CONFIGS["optimized_physical_profiled"]["environment"]["EXPENSIVE_WORK_DISK_COPY_MODE"], "physical")
        self.assertEqual(DIAGNOSTIC_CONFIGS["optimized_auto_profiled"]["environment"]["EXPENSIVE_WORK_DISK_COPY_MODE"], "auto")

    def test_valid_primary_bundle_keeps_paired_statistics(self) -> None:
        bundle = make_bundle("primary")
        report = validate_three_arm_bundle(bundle)
        self.assertTrue(report["valid"], report["errors"])
        self.assertTrue(report["competitive"])
        self.assertEqual(report["summary"]["study_expected_trials_total"], 66)
        self.assertEqual(report["summary"]["complete_triplets"], 18)
        self.assertEqual(report["summary"]["paired_statistics"]["B_vs_A"]["producer_total_wall_ms"]["n"], 18)

    def test_strict_identity_binding_rejects_wrong_digest_commit_tree_and_config(self) -> None:
        for field, value in (("binary_sha256", "00" * 32),
                             ("source_commit", "0000000000000000000000000000000000000000"),
                             ("tree", "1111111111111111111111111111111111111111")):
            bundle = make_bundle("primary")
            bundle["pinned_identities"]["arm_identities"]["expensive_optimized"][field] = value
            report = validate_three_arm_bundle(bundle)
            self.assertFalse(report["valid"], field)
            self.assertTrue(any("identity mismatch" in err for err in report["errors"]), report["errors"])
        bundle = make_bundle("primary")
        trial = next(row for row in bundle["trials"] if row["engine"] == "expensive_original")
        trial["executable_binding"]["binary_sha256"] = "00" * 32
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("primary")
        trial = next(row for row in bundle["trials"] if row["engine"] == "expensive_optimized")
        trial["environment"]["EXPENSIVE_PROFILE_PHASE"] = "1"
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])

    def test_schedule_and_stage_isolation_are_enforced(self) -> None:
        bundle = make_bundle("diagnostic")
        bundle["schedule"][0]["engine"] = "expensive_original"
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("primary")
        bundle["trials"][0]["diagnostic_memory_stat_samples"] = []
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("primary")
        bundle["schedule"][0]["environment"]["EXPENSIVE_WORK_DISK_COPY_MODE"] = "auto"
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])

    def test_diagnostic_stage_is_noncompetitive_and_excluded_from_statistics(self) -> None:
        bundle = make_bundle("diagnostic")
        report = validate_three_arm_bundle(bundle)
        self.assertTrue(report["valid"], report["errors"])
        self.assertFalse(report["competitive"])
        self.assertEqual(report["summary"]["statistical_role"], "NONCOMPETITIVE_DIAGNOSTIC_EXCLUDED")
        self.assertEqual(report["summary"]["paired_comparisons"], {"B_vs_A": [], "B_vs_C": [], "A_vs_C": []})
        bundle["trials"][0]["diagnostic_memory_stat_samples"] = []
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])

    def test_missing_duplicate_trials_terminal_status_and_cleanup_are_rejected(self) -> None:
        bundle = make_bundle("stage1")
        bundle["trials"].pop()
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["trials"][1] = copy.deepcopy(bundle["trials"][0])
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["session_status"] = "IN_PROGRESS"
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["pinned_identities"]["expensive_commit"] = "c" * 40
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["trials"][0]["cleanup"]["cleanup_confirmed"] = False
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["trials"][0]["status"] = "TIMEOUT"
        bundle["trials"][0]["failure_reason"] = "timeout preserved"
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["qualification_stage"] = []
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["trials"][0]["status"] = {"unexpected": "status"}
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["schedule"][0]["trial_id"] = []
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])

    def test_persistence_and_accounting_contracts_are_retained(self) -> None:
        bundle = make_bundle("stage1")
        bundle["trials"][0]["verification"]["host_disk_persistence_verification"]["independent_verification"]["verified"] = False
        report = validate_three_arm_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertTrue(any("persistence" in error.lower() for error in report["errors"]))
        bundle = make_bundle("stage1")
        bundle["trials"][0]["accounting"]["accounting_complete"] = False
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["trials"][0]["cgroup_verification"]["verified"] = False
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle("stage1")
        bundle["trials"][0]["timing"].pop("end_to_end_trial_wall_ms")
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])

    def test_controlled_runner_entry_records_schedule_and_isolated_configs(self) -> None:
        from runner import bind_arm_environment, run_session

        hostile = {
            "EXPENSIVE_WORK_DISK_COPY_MODE": "auto",
            "EXPENSIVE_PROFILE_PHASE": "1",
            "EXPENSIVE_RETAIN_WORK_DISK": "inherited-path",
            "KEEP_ME": "yes",
        }
        env_a = bind_arm_environment(hostile, "expensive_original", "primary")
        env_b = bind_arm_environment(hostile, "expensive_optimized", "primary")
        self.assertEqual(env_a["EXPENSIVE_WORK_DISK_COPY_MODE"], "physical")
        self.assertNotIn("EXPENSIVE_PROFILE_PHASE", env_a)
        self.assertEqual(env_b["EXPENSIVE_WORK_DISK_COPY_MODE"], "physical")
        self.assertNotIn("EXPENSIVE_PROFILE_PHASE", env_b)
        self.assertNotIn("EXPENSIVE_RETAIN_WORK_DISK", env_b)
        self.assertEqual(env_a["KEEP_ME"], "yes")
        baseline_env = bind_arm_environment(hostile, "profile_baseline", "diagnostic")
        physical_env = bind_arm_environment(hostile, "optimized_physical_profiled", "diagnostic")
        auto_env = bind_arm_environment(hostile, "optimized_auto_profiled", "diagnostic")
        self.assertNotIn("EXPENSIVE_WORK_DISK_COPY_MODE", baseline_env)
        self.assertEqual(baseline_env["EXPENSIVE_PROFILE_PHASE"], "1")
        self.assertEqual(physical_env["EXPENSIVE_WORK_DISK_COPY_MODE"], "physical")
        self.assertEqual(physical_env["EXPENSIVE_PROFILE_PHASE"], "1")
        self.assertEqual(auto_env["EXPENSIVE_WORK_DISK_COPY_MODE"], "auto")
        self.assertEqual(auto_env["EXPENSIVE_PROFILE_PHASE"], "1")

        executions: list[dict] = []
        checkpoint_snapshots: list[list[str]] = []

        def controlled_executor(item: dict, output_dir: Path, bundle: dict) -> dict:
            executions.append(copy.deepcopy(item))
            self.assertTrue((output_dir / "schedule.json").is_file())
            checkpoint = json.loads((output_dir / "bundle.json").read_text(encoding="utf-8"))
            statuses = [row["status"] for row in checkpoint["trials"]]
            checkpoint_snapshots.append(statuses)
            current_index = len(executions) - 1
            self.assertEqual(statuses, ["FAILED"] * current_index + ["UNATTEMPTED"] * (len(statuses) - current_index))
            trial = copy.deepcopy(item)
            trial.update({
                "status": "FAILED", "trial_execution_state": "EXECUTED",
                "failure_reason": "CONTROLLED_ENTRY_TEST_ONLY", "exit_code": 1,
                "timing": None, "accounting": None,
            })
            return trial

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "stage1"
            bundle, report = run_session(
                output_dir=out, pairs=1, competitive=True,
                cgroup_parent=Path(td) / "unused-cgroup-parent",
                pinned_identities={**ASSET_IDENTITIES, "arm_identities": copy.deepcopy(identities_for_stage("stage1")),
                    "firecracker_version": ARM_IDENTITIES["firecracker"]["version"],
                    "firecracker_archive_sha256": ARM_IDENTITIES["firecracker"]["archive_sha256"],
                    "firecracker_binary_sha256": ARM_IDENTITIES["firecracker"]["binary_sha256"],
                    "firecracker_reported_version": "Firecracker v1.18.0"},
                agent_ext4=Path(td) / "controlled-fixture.ext4",
                expensive_retain_work_disk=True, trial_executor=controlled_executor,
                three_arm_mode=True, qualification_stage="stage1",
                schedule_override=build_three_arm_schedule(1, stage="stage1"),
            )
            self.assertEqual([row["engine"] for row in executions], list(PRIMARY_ARMS))
            self.assertEqual(checkpoint_snapshots[0], ["UNATTEMPTED"] * 3)
            self.assertEqual(bundle["checkpoint_state"]["executed_trials"], 3)
            self.assertEqual(bundle["session_status"], "FINISHED")
            self.assertFalse(report["valid"])
            self.assertEqual(len(bundle["trials"]), 3)
            receipt = json.loads((out / "schedule.json").read_text(encoding="utf-8"))
            self.assertEqual([row["config_id"] for row in receipt["trials"]], [ARM_CONFIGS[a]["config_id"] for a in PRIMARY_ARMS])
            self.assertTrue((out / "bundle.json").is_file())

            executions.clear()
            checkpoint_snapshots.clear()
            diag_out = Path(td) / "diagnostic"
            diagnostic, diag_report = run_session(
                output_dir=diag_out, pairs=3, competitive=True,
                cgroup_parent=Path(td) / "unused-cgroup-parent",
                pinned_identities={**ASSET_IDENTITIES, "arm_identities": copy.deepcopy(identities_for_stage("diagnostic"))},
                agent_ext4=Path(td) / "controlled-fixture.ext4",
                expensive_retain_work_disk=True, trial_executor=controlled_executor,
                three_arm_mode=True, qualification_stage="diagnostic", diagnostic_mode=True,
                diagnostic_memory_stat_interval_ms=25,
                schedule_override=build_three_arm_schedule(3, stage="diagnostic"),
            )
            schedule_receipt = json.loads((diag_out / "schedule.json").read_text(encoding="utf-8"))
            self.assertEqual(tuple(tuple(row["engine"] for row in schedule_receipt["trials"][i:i + 3]) for i in range(0, 9, 3)), DIAGNOSTIC_ORDERS)
            self.assertFalse(diagnostic["competitive"])
            self.assertFalse(diag_report["competitive"])
            self.assertEqual(len(diagnostic["trials"]), 9)
            self.assertEqual(checkpoint_snapshots[0], ["UNATTEMPTED"] * 9)
            self.assertEqual(diagnostic["checkpoint_state"]["executed_trials"], 9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
