#!/usr/bin/env python3
"""Portable contract tests for Frontier XII three-arm evidence handling."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from three_arm_contract import (  # noqa: E402
    ARMS,
    ARM_IDENTITIES,
    SCHEMA_VERSION,
    build_three_arm_schedule,
    trial_window_available,
    validate_three_arm_bundle,
    verify_firecracker_identity,
)

PINNED = {
    "expensive_commit": "c9398b3f6c0bece567a572d0d675504128f711a4",
    "expensive_tree": "cabfe397bc164380ac3c50b511b01b0c13103745",
    "expensive_binary_sha256": ARM_IDENTITIES["expensive_optimized"]["binary_sha256"],
    "expensive_instrumentation_commit": ARM_IDENTITIES["expensive_optimized"]["instrumentation_commit"],
    "firecracker_version": "v1.18.0",
    "firecracker_archive_sha256": ARM_IDENTITIES["firecracker"]["archive_sha256"],
    "firecracker_binary_sha256": ARM_IDENTITIES["firecracker"]["binary_sha256"],
    "firecracker_reported_version": "Firecracker v1.18.0",
    "kernel_sha256": "01" * 32,
    "initramfs_sha256": "02" * 32,
    "agent_ext4_sha256": "03" * 32,
    "repo_tar_sha256": "cae30af3c43682231e26730a1f99ff5158e34ee07c3cc1468886e1373c24c693",
    "arm_identities": copy.deepcopy(ARM_IDENTITIES),
}


def _trial(item: dict, status: str = "COMPLETED") -> dict:
    engine = item["engine"]
    phases = {
        "provision_to_ready_ms": 140.0, "extract_ms": 12.0,
        "compile_and_initial_test_ms": 210.0, "edit_recompile_and_verify_ms": 235.0,
        "simulated_model_idle_ms": 250.2, "snapshot_create_ms": 48.0,
        "restore_ms": 24.0, "restore_to_first_cmd_ms": 18.0,
        "followup_verify_ms": 19.0, "destroy_ms": 15.0,
    }
    useful = sum(phases[k] for k in ("extract_ms", "compile_and_initial_test_ms",
                  "edit_recompile_and_verify_ms", "restore_to_first_cmd_ms", "followup_verify_ms"))
    total = 1000.0
    steps = [
        {"step": "extract_repo", "elapsed_ms": 12.0, "ok": True, "output": "calc.c calc.h main.c"},
        {"step": "compile_and_initial_test", "elapsed_ms": 210.0, "ok": True, "output": "FAIL pow(3,4)=3 TESTS_FAIL:1 EXIT=1"},
        {"step": "edit_recompile_verify", "elapsed_ms": 235.0, "ok": True, "output": "TESTS_PASS:3/3"},
        {"step": "restored_first_cmd", "elapsed_ms": 18.0, "ok": True, "output": "CALC_OUT:81"},
        {"step": "followup_verify", "elapsed_ms": 19.0, "ok": True, "output": "TESTS_PASS:3/3 AGENT_PERSIST_MARKER_OK"},
    ]
    independent = {
        "trial_id": item["trial_id"], "engine": engine, "status": "VERIFIED", "verified": True,
        "method": "independent_debugfs_cat", "disk_path_checked": f"/tmp/{item['trial_id']}.ext4",
        "disk_sha256": "04" * 32, "input_disk_sha256": PINNED["agent_ext4_sha256"],
        "disk_mutated_from_input": True, "checked_fs_path": "/workspace/final_state.txt",
        "command": ["debugfs", "-R", "cat /workspace/final_state.txt"], "exit_code": 0,
        "stdout": "AGENT_PERSIST_MARKER_OK", "stderr": "", "marker_expected": "AGENT_PERSIST_MARKER_OK",
        "marker_matched": True, "elapsed_ms": 2.0,
    }
    executable = ARM_IDENTITIES[engine]
    binding = ({"binary_sha256": executable["binary_sha256"], "firecracker_version": executable["version"]}
               if engine == "firecracker" else
               {"binary_sha256": executable["binary_sha256"], "instrumentation_commit": executable["instrumentation_commit"],
                "frozen_engine_commit": PINNED["expensive_commit"], "retain_work_disk_env_set": True})
    return {
        **item, "status": status, "trial_execution_state": "EXECUTED", "failure_reason": None if status == "COMPLETED" else "preserved failure",
        "exit_code": 0, "vcpus": 1, "memory_mib": 256,
        "cgroup_verification": {"parent_verified": True, "child_verified": True, "verified": True,
                                 "parent_subtree_control": ["cpu", "io", "memory"], "child_controllers": ["cpu", "io", "memory"]},
        "accounting": {"scope": "whole_trial", "source": "cgroup_v2", "cgroup_v2_verified": True,
                       "controllers_verified": ["cpu", "io", "memory"], "accounting_complete": True,
                       "cgroup_substituted": False, "missing_fields": [], "trial_host_cpu_ms": 412.5,
                       "trial_cpu_user_ms": 340.0, "trial_cpu_sys_ms": 72.5, "cgroup_memory_peak_bytes": 117440512,
                       "trial_io_read_bytes": 8388608, "trial_io_write_bytes": 4194304,
                       "cgroup_memory_events": {"oom": 0, "oom_kill": 0}},
        "phase_accounting": {"useful_work_cpu_ms": None, "useful_work_io_read_bytes": None,
                             "useful_work_io_write_bytes": None, "status": "UNMEASURED_FROZEN_BINARY"},
        "timing": {"disk_clone_ms": 6.4, "runner_subprocess_wall_ms": 1008.0,
                   "producer_total_wall_ms": total, "end_to_end_trial_wall_ms": 1030.0,
                   **phases, "useful_work_wall_ms": useful, "lifecycle_overhead_wall_ms": 227.0},
        "steps": steps,
        "verification": {"expected_initial_test_failure_observed": True, "harness_failure": False,
                         "all_five_steps_verified": True, "host_disk_persisted": True,
                         "guest_path_observed": "/usr/bin:/bin" if engine == "firecracker" else None,
                         "guest_path_verification": {"mode": "observed_guest_preflight", "guest_path": "/usr/bin:/bin", "fixture_preflight_ok": True}
                         if engine == "firecracker" else {"mode": "frozen_binary_explicit_gcc_path", "guest_path": None},
                         "host_disk_persistence_verification": {"method": "independent_debugfs_cat_workspace_final_state_txt",
                             "producer_reported": True, "producer_verification": {"producer_reported": True},
                             "independent_verification": independent}},
        "executable_binding": binding,
        "placement": {"placed": True, "method": "direct_write", "in_cgroup_procs": True, "proc_cgroup_match": True,
                      "final_errno": None, "placement_elapsed_ms": 1.2},
        "cleanup": {"cleanup_confirmed": True, "cleanup_method": "clean_exit", "process_group_empty": True,
                    "remaining_pids": [], "cgroup_read_error": None, "cleanup_elapsed_ms": 0.4},
        "lifecycle_accounting": {"outer_preparation_and_clone": {"wall_ms": 6.4, "cpu_ms": 1.0, "io_read_bytes": 0, "io_write_bytes": 0, "memory_peak_bytes": None, "memory_status": "UNAVAILABLE_SHARED_RUNNER_PROCESS"},
            "producer_subprocess_tree": {"wall_ms": 1008.0, "cpu_ms": 412.5, "io_read_bytes": 8388608,
                "io_write_bytes": 4194304, "memory_peak_is_residency_time": False, "memory_residency_byte_seconds": None, "memory_residency_status": "UNAVAILABLE_NOT_SAMPLED"},
            "outer_independent_verification": {"wall_ms": 2.0, "cpu_ms": 1.0, "io_read_bytes": None, "io_write_bytes": None, "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP"},
            "outer_teardown_and_cleanup": {"wall_ms": 0.4, "cpu_ms": 1.0, "io_read_bytes": None, "io_write_bytes": None, "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP"},
            "accounting_completeness": {"all_scopes_complete": False, "producer_cgroup_complete": True, "unmeasured_terms": ["useful_work_cpu_ms"]},
            "composite_cost_usd": None},
    }


def make_bundle(stage: str = "stage1") -> dict:
    triplets = {"stage1": 1, "primary": 18, "diagnostic": 3}[stage]
    schedule = build_three_arm_schedule(triplets, stage=stage)
    return {
        "schema_version": SCHEMA_VERSION, "qualification_stage": stage, "session_status": "FINISHED",
        "competitive": stage != "diagnostic", "diagnostic_mode": stage == "diagnostic",
        "diagnostic_memory_stat_interval_ms": 25 if stage == "diagnostic" else None,
        "expensive_retain_work_disk": True,
        "instrumentation_overhead_disclosure": {"instrumented": True, "engine_core_modified": False,
            "instrumentation_commit": PINNED["expensive_instrumentation_commit"],
            "binary_sha256": PINNED["expensive_binary_sha256"], "overhead_sources": ["sync_all", "work_disk_copy"],
            "attribution_policy": "Separate exact arm identities; same frozen core."},
        "declared_pairs": triplets, "declared_trials": triplets * 3,
        "resource_contract": {"vcpus": 1, "memory_mib": 256}, "pinned_identities": copy.deepcopy(PINNED),
        "schedule": schedule, "trials": [_trial(item) for item in schedule],
    }


class FrontierXIIThreeArmTests(unittest.TestCase):
    def test_workflow_inputs_paths_order_and_inherited_regressions(self) -> None:
        repo_root = HERE.parent
        workflow = (repo_root / ".github" / "workflows" / "frontier-vii-c9398b3f-coding-agent-v3.yml").read_text(encoding="utf-8")
        base_tests = (repo_root / "frontier11-calc-repo" / "test_frontier11.py").read_text(encoding="utf-8")
        test_methods = [line for line in base_tests.splitlines() if line.startswith("    def test_")]
        self.assertEqual(len(test_methods), 49)
        self.assertLess(workflow.index("frontier7-c9398b3f/handoff.py qualification inputs"), workflow.index("python3 bench/fetch.py"))
        self.assertIn("inputs/original/coding_agent_eval", workflow)
        self.assertIn("inputs/optimized/coding_agent_eval", workflow)
        self.assertIn("--original-expensive-bin inputs/original/coding_agent_eval", workflow)
        self.assertIn("--optimized-expensive-bin inputs/optimized/coding_agent_eval", workflow)
        self.assertIn("git worktree add --detach", workflow)
        self.assertIn("e53e66a067eb225aa3b5906fe32bdf02b1e64176", workflow)
        self.assertIn("5029d1d948282543df0873aa3c4cad831a5e0bf0", workflow)
        self.assertIn("--firecracker-sha 1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd", workflow)
        runner = (HERE / "runner.py").read_text(encoding="utf-8")
        for option in ("--three-arm", "--qualification-stage", "--original-expensive-bin", "--optimized-expensive-bin"):
            self.assertIn(option, runner)
        for digest in (ARM_IDENTITIES["expensive_original"]["binary_sha256"],
                       ARM_IDENTITIES["expensive_optimized"]["binary_sha256"]):
            self.assertIn(digest, workflow)

    def test_primary_schedule_has_each_permutation_exactly_three_times(self) -> None:
        schedule = build_three_arm_schedule(18, stage="primary")
        orders = [tuple(item["engine"] for item in schedule[i:i + 3]) for i in range(0, len(schedule), 3)]
        self.assertEqual(len(schedule), 54)
        self.assertEqual({order: orders.count(order) for order in set(orders)}, {order: 3 for order in set(orders)})

    def test_trial_deadline_preserves_upload_reserve(self) -> None:
        self.assertTrue(trial_window_available(600.0, 180, 420))
        self.assertFalse(trial_window_available(599.9, 180, 420))

    def test_stage_triplet_counts_and_arm_membership_are_fixed(self) -> None:
        self.assertEqual(len(build_three_arm_schedule(1, stage="stage1")), 3)
        self.assertEqual(len(build_three_arm_schedule(3, stage="diagnostic")), 9)
        with self.assertRaises(ValueError):
            build_three_arm_schedule(15, stage="primary")

    def test_valid_triplet_bundle_emits_three_paired_comparisons(self) -> None:
        bundle = make_bundle("primary")
        optimized = next(t for t in bundle["trials"] if t["engine"] == "expensive_optimized" and t["triplet_index"] == 1)
        optimized["timing"]["producer_total_wall_ms"] = 1020.0
        optimized["timing"]["end_to_end_trial_wall_ms"] = 1030.0
        report = validate_three_arm_bundle(bundle)
        self.assertTrue(report["valid"], report["errors"])
        pairs = report["summary"]["paired_comparisons"]
        self.assertEqual(set(pairs), {"B_vs_A", "B_vs_C", "A_vs_C"})
        row = next(row for row in pairs["B_vs_A"] if row["triplet_index"] == 1)
        self.assertAlmostEqual(row["producer_total_wall_ms"]["ratio"], 1.02)
        stats = report["summary"]["paired_statistics"]["B_vs_A"]["producer_total_wall_ms"]
        self.assertEqual(stats["n"], 18)
        self.assertEqual(stats["wins_left_lower"] + stats["wins_right_lower"] + stats["ties"], 18)

    def test_strict_arm_binary_binding_rejects_wrong_digest(self) -> None:
        bundle = make_bundle()
        trial = next(t for t in bundle["trials"] if t["engine"] == "expensive_original")
        trial["executable_binding"]["binary_sha256"] = "00" * 32
        report = validate_three_arm_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertTrue(any("executable identity mismatch" in error for error in report["errors"]))

    def test_schedule_metadata_must_match_order_and_trial_identity(self) -> None:
        bundle = make_bundle()
        bundle["schedule"][0]["position_in_pair"] = 3
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle()
        bundle["schedule"][0]["pair_index"] = 2
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle()
        bundle["trials"][0]["triplet_index"] = 2
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])

    def test_missing_or_duplicate_trials_are_rejected(self) -> None:
        bundle = make_bundle()
        bundle["trials"].pop()
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle()
        bundle["trials"][1] = copy.deepcopy(bundle["trials"][0])
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])

    def test_persistence_failure_is_not_qualified(self) -> None:
        bundle = make_bundle()
        trial = bundle["trials"][0]
        trial["verification"]["host_disk_persistence_verification"]["independent_verification"]["verified"] = False
        report = validate_three_arm_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertTrue(any("persistence" in error.lower() for error in report["errors"]))

    def test_diagnostic_sampling_is_separate_and_reports_anon_and_file(self) -> None:
        bundle = make_bundle("diagnostic")
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        for trial in bundle["trials"]:
            trial["diagnostic_memory_stat_samples"] = [{"anon": 1024, "file": 2048}]
            trial["diagnostic_memory_stat_summary"] = {"sample_count": 1, "peak_anon": 1024, "peak_file": 2048}
        report = validate_three_arm_bundle(bundle)
        self.assertTrue(report["valid"])
        self.assertFalse(report["competitive"])
        self.assertEqual(report["summary"]["statistical_role"], "NONCOMPETITIVE_DIAGNOSTIC_EXCLUDED")
        self.assertEqual(report["summary"]["paired_comparisons"]["B_vs_A"], [])
        primary = make_bundle("stage1")
        primary["trials"][0]["diagnostic_memory_stat_samples"] = []
        self.assertFalse(validate_three_arm_bundle(primary)["valid"])

    def test_unconfirmed_cleanup_and_failed_trial_are_preserved_as_failure(self) -> None:
        bundle = make_bundle()
        bundle["trials"][0]["cleanup"]["cleanup_confirmed"] = False
        self.assertFalse(validate_three_arm_bundle(bundle)["valid"])
        bundle = make_bundle()
        bundle["trials"][0]["status"] = "FAILED"
        bundle["trials"][0]["failure_reason"] = "test failure preserved"
        report = validate_three_arm_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertTrue(any("complete triplets" in error for error in report["errors"]))

    def test_firecracker_archive_and_executable_digests_are_distinct(self) -> None:
        identity = ARM_IDENTITIES["firecracker"]
        self.assertNotEqual(identity["archive_sha256"], identity["binary_sha256"])
        verify_firecracker_identity(identity["archive_sha256"], identity["binary_sha256"], "Firecracker v1.18.0")
        with self.assertRaisesRegex(ValueError, "archive"):
            verify_firecracker_identity(identity["binary_sha256"], identity["binary_sha256"], "Firecracker v1.18.0")
        with self.assertRaisesRegex(ValueError, "executable"):
            verify_firecracker_identity(identity["archive_sha256"], identity["archive_sha256"], "Firecracker v1.18.0")
        with self.assertRaisesRegex(ValueError, "archive"):
            verify_firecracker_identity(identity["binary_sha256"], identity["archive_sha256"], "Firecracker v1.18.0")

    def test_old_red_current_green_for_all_reported_validator_defects(self) -> None:
        legacy_commit = "dfeaf2ac45b18734ae5a77712c163aadf3b000ac"
        with tempfile.TemporaryDirectory() as td:
            legacy_dir = Path(td)
            for name in ("validator.py", "three_arm_contract.py"):
                path = f"frontier12-calc-repo/{name}"
                result = subprocess.run(
                    ["git", "show", f"{legacy_commit}:{path}"],
                    cwd=HERE.parent, check=True, capture_output=True, text=True,
                )
                (legacy_dir / name).write_text(result.stdout, encoding="utf-8")

            def accepted_by_legacy(bundle: dict) -> bool:
                legacy_bundle = copy.deepcopy(bundle)
                legacy_bundle["schema_version"] = "frontierxii-three-arm-v1"
                legacy_bundle["pinned_identities"]["firecracker_binary_sha256"] = ARM_IDENTITIES["firecracker"]["archive_sha256"]
                legacy_bundle["pinned_identities"]["arm_identities"]["firecracker"]["binary_sha256"] = ARM_IDENTITIES["firecracker"]["archive_sha256"]
                for trial in legacy_bundle["trials"]:
                    if trial.get("engine") == "firecracker" and isinstance(trial.get("executable_binding"), dict):
                        trial["executable_binding"]["binary_sha256"] = ARM_IDENTITIES["firecracker"]["archive_sha256"]
                result = subprocess.run(
                    [sys.executable, "-c",
                     "import json,sys; from three_arm_contract import validate_three_arm_bundle; "
                     "print(json.dumps(validate_three_arm_bundle(json.load(sys.stdin))))"],
                    cwd=legacy_dir, input=json.dumps(legacy_bundle), text=True, capture_output=True,
                    env={**os.environ, "PYTHONPATH": str(legacy_dir)}, check=True,
                )
                return json.loads(result.stdout)["valid"]

            cases = []
            for key in ("end_to_end_trial_wall_ms", "runner_subprocess_wall_ms"):
                bundle = make_bundle()
                bundle["trials"][0]["timing"].pop(key)
                cases.append((f"missing {key}", bundle))
            bundle = make_bundle()
            bundle["trials"][0]["exit_code"] = 7
            cases.append(("completed with nonzero exit", bundle))
            bundle = make_bundle()
            bundle["session_status"] = "IN_PROGRESS"
            cases.append(("nonterminal session", bundle))
            bundle = make_bundle()
            firecracker_trial = next(t for t in bundle["trials"] if t["engine"] == "firecracker")
            firecracker_trial["executable_binding"]["binary_sha256"] = ARM_IDENTITIES["firecracker"]["archive_sha256"]
            cases.append(("archive digest used as executable identity", bundle))
            bundle = make_bundle()
            bundle["trials"][0]["lifecycle_accounting"]["outer_teardown_and_cleanup"]["wall_ms"] = 40.0
            cases.append(("overlapping lifecycle wall scopes", bundle))
            bundle = make_bundle()
            bundle["trials"][0]["lifecycle_accounting"]["outer_preparation_and_clone"].pop("memory_status")
            cases.append(("unavailable measurement without a reason", bundle))
            bundle = make_bundle("primary")
            ordered = bundle["schedule"]
            groups = [ordered[i:i + 3] for i in range(0, len(ordered), 3)]
            interleaved = [item for position in range(3) for group in groups for item in group if item["position_in_pair"] == position + 1]
            bundle["schedule"] = interleaved
            by_id = {trial["trial_id"]: trial for trial in bundle["trials"]}
            bundle["trials"] = [by_id[item["trial_id"]] for item in interleaved]
            cases.append(("interleaved triplets", bundle))

            for label, bundle in cases:
                with self.subTest(defect=label):
                    self.assertTrue(accepted_by_legacy(bundle), f"legacy validator did not reproduce old-red: {label}")
                    report = validate_three_arm_bundle(bundle)
                    self.assertFalse(report["valid"], f"current v2 validator accepted: {label}")

    def test_runner_session_entrypoint_executes_controlled_three_arm_commands(self) -> None:
        from runner import run_session

        executions: list[str] = []
        def controlled_executor(item: dict, output_dir: Path, bundle: dict) -> dict:
            arm = item["engine"]
            result = subprocess.run(
                [sys.executable, "-c", "import sys; print(sys.argv[1])", arm],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(result.stdout.strip(), arm)
            executions.append(arm)
            trial = copy.deepcopy(item)
            trial.update({
                "status": "FAILED", "trial_execution_state": "EXECUTED",
                "failure_reason": "CONTROLLED_RUNNER_INTEGRATION_NOT_HARDWARE_QUALIFICATION",
                "exit_code": 0, "timing": None, "accounting": None,
            })
            return trial

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle, report = run_session(
                output_dir=root / "out", pairs=1, competitive=True,
                cgroup_parent=root / "unused-cgroup-parent", pinned_identities=copy.deepcopy(PINNED),
                agent_ext4=root / "controlled-fixture.ext4", trial_executor=controlled_executor,
                three_arm_mode=True, qualification_stage="stage1",
                schedule_override=build_three_arm_schedule(1, stage="stage1"),
            )
            self.assertEqual(executions, ["expensive_original", "expensive_optimized", "firecracker"])
            self.assertEqual(len(bundle["schedule"]), 3)
            self.assertEqual(len(bundle["trials"]), 3)
            self.assertEqual(bundle["session_status"], "FINISHED")
            self.assertFalse(report["valid"], "test-only subprocess evidence must never qualify a hardware triplet")
            self.assertEqual(report["summary"]["complete_triplets"], 0)
            self.assertTrue((root / "out" / "schedule.json").is_file())
            self.assertTrue((root / "out" / "bundle.json").is_file())

            executions.clear()
            diagnostic, diagnostic_report = run_session(
                output_dir=root / "diagnostic-out", pairs=3, competitive=True,
                cgroup_parent=root / "unused-cgroup-parent", pinned_identities=copy.deepcopy(PINNED),
                agent_ext4=root / "controlled-fixture.ext4", trial_executor=controlled_executor,
                three_arm_mode=True, qualification_stage="diagnostic", diagnostic_mode=True,
                diagnostic_memory_stat_interval_ms=25,
                schedule_override=build_three_arm_schedule(3, stage="diagnostic"),
            )
            schedule_receipt = json.loads((root / "diagnostic-out" / "schedule.json").read_text())
            self.assertEqual(len(diagnostic["schedule"]), 9)
            self.assertFalse(diagnostic["competitive"])
            self.assertFalse(schedule_receipt["competitive"])
            self.assertFalse(diagnostic_report["competitive"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
