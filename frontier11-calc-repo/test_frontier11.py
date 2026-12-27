#!/usr/bin/env python3
"""Offline regression test suite for Frontier XI v2 runner and strict validator.

Covers all 5 corrective gates:
  1. Complete cgroup v2 accounting (parent + child cpu/memory/io), rejection of
     missing counters, RSS-to-cgroup substitution, and zero-I/O fallback.
  2. Whole-trial vs unmeasured useful-work separation, disjoint phase timing /
     restore timestamp verification, and separate disk_clone_ms for both arms.
  3. Exact per-engine guest PATH/toolchain/persistence provenance and expected
     initial test failure kept distinct from harness failure.
  4. Pre-execution schedule check-in, atomic incremental checkpointing,
     accurate SIGKILL vs OOM classification, and independent 15-pair competitive CLI gate.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from runner import (  # noqa: E402
    main as runner_main,
    resolve_expensive_executable,
    _live_pgroup_pids_strict,
    _place_pid_in_cgroup,
    _proc_cgroup_matches,
    _read_cgroup_pids_strict,
    _run_in_cgroup,
    _terminate_trial_group,
    preflight_child_placement,
    build_schedule,
    classify_termination,
    map_raw_producer_to_trial,
    prepare_trial_cgroup,
    read_cgroup_v2_counters,
    run_session,
)
from validator import SCHEMA_VERSION, validate_bundle  # noqa: E402

PINNED_IDENTITIES = {
    "expensive_commit": "c9398b3f6c0bece567a572d0d675504128f711a4",
    "firecracker_version": "v1.18.0",
    "kernel_sha256": "008430db18218583a9aea5293711a92a1b0242754e8590c6afaed11bfe77f5d4",
    "initramfs_sha256": "a7ae7af2dd5df7df0c92d07a9c14917166d529a35837f8d0141900ccc81f4726",
    "agent_ext4_sha256": "11" * 32,
    "repo_tar_sha256": "cae30af3c43682231e26730a1f99ff5158e34ee07c3cc1468886e1373c24c693",
}


def make_raw_producer(engine: str) -> dict:
    base = {
        "runtime": engine,
        "memory_mib": 256,
        "vcpus": 1,
        "provision_to_ready_ms": 140.0 if engine == "expensive" else 165.0,
        "extract_ms": 12.0,
        "compile_and_initial_test_ms": 210.0,
        "edit_recompile_and_verify_ms": 235.0,
        "simulated_model_idle_ms": 250.2,
        "snapshot_create_ms": 48.0,
        "snapshot_manifest_bytes": 4096,
        "snapshot_memory_bytes": 268435456,
        "restore_ms": 24.0,
        "restore_to_first_cmd_ms": 18.0,
        "followup_verify_ms": 19.0,
        "destroy_ms": 15.0 if engine == "expensive" else 420.0,
        "total_wall_ms": 980.0 if engine == "expensive" else 1410.0,
        "peak_rss_kib": 94208,
        "host_disk_persisted": True,
        "steps": [
            {"step": "extract_repo", "elapsed_ms": 12.0, "ok": True, "output": "calc.c\ncalc.h\nmain.c"},
            {
                "step": "compile_and_initial_test",
                "elapsed_ms": 210.0,
                "ok": True,
                "output": "FAIL pow(3,4)=3\nTESTS_FAIL:1\nEXIT=1",
            },
            {"step": "edit_recompile_verify", "elapsed_ms": 235.0, "ok": True, "output": "TESTS_PASS:3/3"},
            {"step": "restored_first_cmd", "elapsed_ms": 18.0, "ok": True, "output": "CALC_OUT:81"},
            {
                "step": "followup_verify",
                "elapsed_ms": 19.0,
                "ok": True,
                "output": "TESTS_PASS:3/3\nAGENT_PERSIST_MARKER_OK",
            },
        ],
    }
    if engine == "firecracker":
        base["guest_path"] = "/usr/bin:/bin"
        base["fixture_preflight_ok"] = True
        base["fixture_preflight_ms"] = 4.2
        base["host_disk_verification"] = {
            "exit_code": 0,
            "stdout": "AGENT_PERSIST_MARKER_OK\n",
            "stderr": "",
            "checked_fs_path": "/workspace/final_state.txt",
        }
    else:
        base["cpu_user_ms"] = 310.0
        base["cpu_sys_ms"] = 45.0
    return base


def make_valid_cgroup_verification(trial_id: str) -> dict:
    return {
        "parent_path": "/sys/fs/cgroup/frontier11",
        "parent_controllers": ["cpu", "io", "memory"],
        "parent_subtree_control": ["cpu", "io", "memory"],
        "child_path": f"/sys/fs/cgroup/frontier11/{trial_id}",
        "child_controllers": ["cpu", "io", "memory"],
        "required_controllers": ["cpu", "memory", "io"],
        "parent_verified": True,
        "child_verified": True,
        "verified": True,
        "missing_controllers": [],
    }


def make_valid_cgroup_counters() -> dict:
    return {
        "scope": "whole_trial",
        "source": "cgroup_v2",
        "cgroup_v2_verified": True,
        "controllers_verified": ["cpu", "io", "memory"],
        "accounting_complete": True,
        "cgroup_substituted": False,
        "missing_fields": [],
        "trial_host_cpu_ms": 412.5,
        "trial_cpu_user_ms": 340.0,
        "trial_cpu_sys_ms": 72.5,
        "cgroup_memory_peak_bytes": 112 * 1024 * 1024,
        "trial_io_read_bytes": 8 * 1024 * 1024,
        "trial_io_write_bytes": 4 * 1024 * 1024,
        "cgroup_memory_events": {"oom": 0, "oom_kill": 0},
    }


def make_valid_bundle(pairs: int = 15) -> dict:
    schedule = build_schedule(pairs)
    trials = []
    for item in schedule:
        raw = make_raw_producer(item["engine"])
        indep = {
            "trial_id": item["trial_id"],
            "engine": item["engine"],
            "status": "VERIFIED",
            "verified": True,
            "method": "independent_debugfs_cat",
            "disk_path_checked": f"/tmp/{item['trial_id']}_final.ext4",
            "disk_sha256": "22" * 32,
            "input_disk_sha256": PINNED_IDENTITIES["agent_ext4_sha256"],
            "disk_mutated_from_input": True,
            "checked_fs_path": "/workspace/final_state.txt",
            "command": ["debugfs", "-R", "cat /workspace/final_state.txt", f"/tmp/{item['trial_id']}_final.ext4"],
            "exit_code": 0,
            "stdout": "AGENT_PERSIST_MARKER_OK\n",
            "stderr": "",
            "marker_expected": "AGENT_PERSIST_MARKER_OK",
            "marker_matched": True,
            "elapsed_ms": 3.1,
        }
        trial = map_raw_producer_to_trial(
            item,
            raw,
            exit_code=0,
            timed_out=False,
            disk_clone_ms=6.4,
            runner_subprocess_wall_ms=raw["total_wall_ms"] + 8.0,
            cgroup_verification=make_valid_cgroup_verification(item["trial_id"]),
            cgroup_counters=make_valid_cgroup_counters(),
            competitive=True,
            independent_persistence_receipt=indep,
        )
        trial["trial_execution_state"] = "EXECUTED"
        trial["placement"] = {
            "placed": True,
            "method": "direct_write",
            "direct_errno": None,
            "direct_errno_name": None,
            "final_errno": None,
            "final_errno_name": None,
            "error_detail": None,
            "in_cgroup_procs": True,
            "proc_cgroup_match": True,
            "placement_elapsed_ms": 1.2,
        }
        trial["cleanup"] = {
            "cleanup_confirmed": True,
            "cleanup_method": "clean_exit",
            "process_group_empty": True,
            "remaining_pids": [],
            "cgroup_read_error": None,
            "cleanup_elapsed_ms": 0.4,
        }
        trials.append(trial)
    return {
        "schema_version": SCHEMA_VERSION,
        "session_status": "FINISHED",
        "competitive": True,
        "declared_pairs": pairs,
        "declared_trials": pairs * 2,
        "resource_contract": {"vcpus": 1, "memory_mib": 256},
        "pinned_identities": copy.deepcopy(PINNED_IDENTITIES),
        "trials": trials,
    }


class TestFrontier11V2(unittest.TestCase):
    def test_01_valid_15_pair_competitive_bundle_passes(self) -> None:
        bundle = make_valid_bundle(15)
        report = validate_bundle(bundle, competitive=True)
        self.assertTrue(report["valid"], msg=report["errors"])
        self.assertEqual(report["verdict"], "QUALIFIED_COMPETITIVE_VALID")
        self.assertEqual(report["summary"]["matched_completed_pairs"], 15)
        # Verify Expensive did NOT inject assumed guest_path
        exp_trial = bundle["trials"][0]
        self.assertEqual(exp_trial["engine"], "expensive")
        self.assertIsNone(exp_trial["verification"]["guest_path_observed"])
        self.assertEqual(
            exp_trial["verification"]["guest_path_verification"]["mode"],
            "frozen_binary_explicit_gcc_path",
        )
        # Verify Firecracker recorded observed guest_path
        fc_trial = bundle["trials"][1]
        self.assertEqual(fc_trial["engine"], "firecracker")
        self.assertEqual(fc_trial["verification"]["guest_path_observed"], "/usr/bin:/bin")
        # Verify separate disk_clone_ms recorded for both arms
        self.assertEqual(exp_trial["timing"]["disk_clone_ms"], 6.4)
        self.assertEqual(fc_trial["timing"]["disk_clone_ms"], 6.4)

    def test_02_reject_missing_cgroup_counters_and_incomplete_hold(self) -> None:
        # Runner must mark missing cgroup counters as INCOMPLETE_HOLD (never COMPLETED, never 0)
        item = build_schedule(1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "cg_parent"
            parent.mkdir()
            (parent / "cgroup.controllers").write_text("cpu memory\n", encoding="utf-8")
            (parent / "cgroup.subtree_control").write_text("cpu memory\n", encoding="utf-8")
            cg_ver = prepare_trial_cgroup(parent, item["trial_id"])
            self.assertFalse(cg_ver["verified"])
            self.assertIn("io", cg_ver["missing_controllers"])
            counters = read_cgroup_v2_counters(Path(cg_ver["child_path"]), cg_ver)
            self.assertIsNone(counters["trial_io_read_bytes"])
            self.assertIsNone(counters["trial_io_write_bytes"])
            self.assertIsNone(counters["cgroup_memory_peak_bytes"])
            trial = map_raw_producer_to_trial(
                item,
                make_raw_producer("expensive"),
                exit_code=0,
                timed_out=False,
                disk_clone_ms=5.0,
                runner_subprocess_wall_ms=1000.0,
                cgroup_verification=cg_ver,
                cgroup_counters=counters,
                competitive=True,
            )
            self.assertEqual(trial["status"], "INCOMPLETE_HOLD")
            self.assertIn("MISSING_CGROUP_V2_ACCOUNTING", trial["failure_reason"])

        # Validator must reject bundle with missing memory.peak or missing io controller
        bundle = make_valid_bundle(15)
        bundle["trials"][0]["accounting"]["cgroup_memory_peak_bytes"] = None
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("cgroup_memory_peak_bytes" in e for e in report["errors"]))

    def test_03_reject_rss_to_cgroup_substitution(self) -> None:
        bundle = make_valid_bundle(15)
        bundle["trials"][0]["accounting"]["cgroup_substituted"] = True
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("RSS-to-cgroup substitution" in e for e in report["errors"]))

        bundle2 = make_valid_bundle(15)
        bundle2["trials"][0]["accounting"]["source"] = "rusage_proc_fallback"
        report2 = validate_bundle(bundle2, competitive=True)
        self.assertFalse(report2["valid"])
        self.assertTrue(any("accounting.source" in e for e in report2["errors"]))

    def test_04_reject_zero_io_without_verified_io_controller(self) -> None:
        bundle = make_valid_bundle(15)
        bundle["trials"][0]["accounting"]["controllers_verified"] = ["cpu", "memory"]
        bundle["trials"][0]["cgroup_verification"]["child_controllers"] = ["cpu", "memory"]
        bundle["trials"][0]["accounting"]["trial_io_read_bytes"] = 0
        bundle["trials"][0]["accounting"]["trial_io_write_bytes"] = 0
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("controllers_verified" in e or "child_controllers" in e for e in report["errors"]))

    def test_05_reject_shorter_than_declared_pairs_in_competitive_mode(self) -> None:
        short_bundle = make_valid_bundle(pairs=2)
        report = validate_bundle(short_bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("declared_pairs == 15" in e for e in report["errors"]))
        self.assertTrue(any("exactly 30 trials" in e for e in report["errors"]))

    def test_06_reject_unattempted_trials_in_competitive_mode(self) -> None:
        bundle = make_valid_bundle(15)
        bundle["trials"][-1]["status"] = "UNATTEMPTED"
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("UNATTEMPTED" in e for e in report["errors"]))

    def test_07_reject_phase_overlap_and_restore_timestamp_mismatch(self) -> None:
        # Case A: sum of phases exceeds producer_total_wall_ms
        bundle = make_valid_bundle(15)
        bundle["trials"][0]["timing"]["producer_total_wall_ms"] = 500.0
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("overlapping phases" in e for e in report["errors"]))

        # Case B: restore_to_first_cmd_ms inflated to include restore_ms (mismatches step elapsed_ms)
        bundle2 = make_valid_bundle(15)
        bundle2["trials"][0]["timing"]["restore_to_first_cmd_ms"] = 42.0  # 24.0 + 18.0
        bundle2["trials"][0]["timing"]["useful_work_wall_ms"] += 24.0
        report2 = validate_bundle(bundle2, competitive=True)
        self.assertFalse(report2["valid"])
        self.assertTrue(any("restored_first_cmd" in e and "mismatches" in e for e in report2["errors"]))

    def test_08_reject_whole_trial_relabeled_as_useful_work_cpu(self) -> None:
        bundle = make_valid_bundle(15)
        bundle["trials"][0]["phase_accounting"]["useful_work_cpu_ms"] = 412.5
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("useful_work_cpu_ms" in e for e in report["errors"]))

    def test_09_reject_injected_assumed_guest_path_on_expensive(self) -> None:
        bundle = make_valid_bundle(15)
        bundle["trials"][0]["verification"]["guest_path_verification"]["guest_path"] = "/usr/bin:/bin"
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("must not inject assumed guest_path" in e for e in report["errors"]))

    def test_10_sigkill_vs_oom_classification(self) -> None:
        # SIGKILL with cgroup oom_kill > 0 => OOM_KILLED
        st1, _ = classify_termination(-9, False, {"oom": 1, "oom_kill": 1})
        self.assertEqual(st1, "OOM_KILLED")

        # SIGKILL with oom_kill == 0 and oom == 0 => UNKNOWN_SIGNAL_TERMINATION
        st2, _ = classify_termination(-9, False, {"oom": 0, "oom_kill": 0})
        self.assertEqual(st2, "UNKNOWN_SIGNAL_TERMINATION")

        # SIGKILL without memory.events => UNKNOWN_SIGNAL_TERMINATION
        st3, _ = classify_termination(-9, False, None)
        self.assertEqual(st3, "UNKNOWN_SIGNAL_TERMINATION")

        # Validator rejects OOM_KILLED when memory.events shows 0 OOM kills
        bundle = make_valid_bundle(15)
        bundle["trials"][2]["status"] = "OOM_KILLED"
        bundle["trials"][2]["exit_code"] = -9
        bundle["trials"][2]["failure_reason"] = "claimed OOM"
        bundle["trials"][2]["accounting"]["cgroup_memory_events"] = {"oom": 0, "oom_kill": 0}
        report = validate_bundle(bundle, competitive=True)
        self.assertFalse(report["valid"])
        self.assertTrue(any("OOM_KILLED requires cgroup memory.events" in e for e in report["errors"]))

    def test_11_expected_initial_test_failure_distinct_from_harness_failure(self) -> None:
        item = build_schedule(1)[0]
        raw = make_raw_producer("expensive")
        trial = map_raw_producer_to_trial(
            item,
            raw,
            exit_code=0,
            timed_out=False,
            disk_clone_ms=4.0,
            runner_subprocess_wall_ms=990.0,
            cgroup_verification=make_valid_cgroup_verification(item["trial_id"]),
            cgroup_counters=make_valid_cgroup_counters(),
            competitive=True,
        )
        self.assertEqual(trial["status"], "COMPLETED")
        self.assertTrue(trial["verification"]["expected_initial_test_failure_observed"])
        self.assertFalse(trial["verification"]["harness_failure"])

    def test_12_pre_execution_schedule_and_incremental_checkpointing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            dummy_disk = Path(tmp) / "agent.ext4"
            dummy_disk.write_bytes(b"ext4")

            calls = {"n": 0}

            class SimulatedDeadlineAbort(RuntimeError):
                pass

            def mock_executor(item: dict, _out: Path, _bundle: dict) -> dict:
                calls["n"] += 1
                if calls["n"] == 1:
                    # Verify schedule.json and initial 30-trial UNATTEMPTED bundle already exist on disk!
                    sched = json.loads((out_dir / "schedule.json").read_text(encoding="utf-8"))
                    self.assertEqual(len(sched["trials"]), 30)
                    initial_bundle = json.loads((out_dir / "bundle.json").read_text(encoding="utf-8"))
                    self.assertEqual(initial_bundle["checkpoint_state"]["unattempted_trials"], 30)
                    return map_raw_producer_to_trial(
                        item,
                        make_raw_producer(item["engine"]),
                        exit_code=0,
                        timed_out=False,
                        disk_clone_ms=5.0,
                        runner_subprocess_wall_ms=1000.0,
                        cgroup_verification=make_valid_cgroup_verification(item["trial_id"]),
                        cgroup_counters=make_valid_cgroup_counters(),
                        competitive=True,
                    )
                if calls["n"] == 2:
                    return map_raw_producer_to_trial(
                        item,
                        None,
                        exit_code=-9,
                        timed_out=False,
                        disk_clone_ms=5.0,
                        runner_subprocess_wall_ms=100.0,
                        cgroup_verification=make_valid_cgroup_verification(item["trial_id"]),
                        cgroup_counters=make_valid_cgroup_counters(),
                        competitive=True,
                    )
                raise SimulatedDeadlineAbort("45-minute runner deadline reached")

            with self.assertRaises(SimulatedDeadlineAbort):
                run_session(
                    output_dir=out_dir,
                    pairs=15,
                    competitive=True,
                    cgroup_parent=Path(tmp) / "unused",
                    pinned_identities=PINNED_IDENTITIES,
                    agent_ext4=dummy_disk,
                    trial_executor=mock_executor,
                )

            # Confirm incremental checkpoint survived abort with 1 COMPLETED, 1 UNKNOWN_SIGNAL_TERMINATION, 28 UNATTEMPTED
            saved = json.loads((out_dir / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["checkpoint_state"]["completed_trials"], 1)
            self.assertEqual(saved["checkpoint_state"]["failed_or_other_trials"], 1)
            self.assertEqual(saved["checkpoint_state"]["unattempted_trials"], 28)
            self.assertEqual(saved["trials"][0]["status"], "COMPLETED")
            self.assertEqual(saved["trials"][1]["status"], "UNKNOWN_SIGNAL_TERMINATION")
            self.assertEqual(saved["trials"][2]["status"], "UNATTEMPTED")

    def test_13_cli_validator_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            valid_path = Path(tmp) / "valid.json"
            short_path = Path(tmp) / "short.json"
            valid_path.write_text(json.dumps(make_valid_bundle(15)), encoding="utf-8")
            short_path.write_text(json.dumps(make_valid_bundle(2)), encoding="utf-8")

            res_ok = subprocess.run(
                [sys.executable, str(SCRIPT_DIR / "validator.py"), str(valid_path), "--competitive"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stdout + res_ok.stderr)

            res_fail = subprocess.run(
                [sys.executable, str(SCRIPT_DIR / "validator.py"), str(short_path), "--competitive"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_fail.returncode, 1)


    def test_14_timeout_kills_entire_process_group_and_confirms_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "grandchild.pid"
            # Spawn a child that spawns a detached-ish grandchild in the same session/pgroup
            script = (
                "import os, subprocess, sys, time; "
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                f"open({str(pid_file)!r}, 'w').write(str(gc.pid)); "
                "time.sleep(60)"
            )
            rc, timed_out, _out, _err, _wall, cleanup, _placement = _run_in_cgroup(
                [sys.executable, "-c", script],
                {},
                None,
                timeout_s=0.4,
                cleanup_grace_s=2.0,
            )
            self.assertTrue(timed_out)
            self.assertIsNone(rc)
            self.assertTrue(cleanup["cleanup_confirmed"], msg=cleanup)
            self.assertTrue(cleanup["process_group_empty"], msg=cleanup)
            self.assertEqual(cleanup["remaining_pids"], [])
            # Verify grandchild PID is gone (ESRCH)
            self.assertTrue(pid_file.exists())
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            # Verify grandchild PID is gone or already dead/zombie (never running)
            stat_path = Path(f"/proc/{gc_pid}/stat")
            if stat_path.exists():
                stat = stat_path.read_text(encoding="utf-8")
                state = stat[stat.rfind(")") + 2 :].split()[0]
                self.assertIn(state, ("Z", "X"), msg=f"grandchild still alive: {stat}")

    def test_15_mock_cgroup_kill_and_emptiness_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "trial_cg"
            cg.mkdir()
            procs = cg / "cgroup.procs"
            kill_file = cg / "cgroup.kill"
            procs.write_text("", encoding="utf-8")
            kill_file.write_text("", encoding="utf-8")

            class FakeProc:
                pid = 99999999  # non-existent PID, safe for killpg ESRCH
                def poll(self):
                    return -9

            cleanup = _terminate_trial_group(FakeProc(), cg, grace_s=0.3)
            self.assertTrue(cleanup["cleanup_confirmed"], msg=cleanup)
            self.assertIn("cgroup_kill", cleanup["cleanup_method"])
            self.assertEqual(kill_file.read_text(encoding="utf-8").strip(), "1")
            self.assertEqual(cleanup["remaining_pids"], [])

    def test_16_nonempty_residual_cgroup_reports_unconfirmed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "trial_cg"
            cg.mkdir()
            # Simulate our own PID stuck in cgroup.procs (runner explicitly refuses to kill self)
            import os as _os
            (cg / "cgroup.procs").write_text(f"{_os.getpid()}\n", encoding="utf-8")

            class FakeProc:
                pid = 99999999
                def poll(self):
                    return -9

            cleanup = _terminate_trial_group(FakeProc(), cg, grace_s=0.15)
            self.assertFalse(cleanup["cleanup_confirmed"])
            self.assertEqual(cleanup["remaining_pids"], [_os.getpid()])

    def test_17_session_budget_reserves_upload_time_and_retains_15_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            dummy_disk = Path(tmp) / "agent.ext4"
            dummy_disk.write_bytes(b"ext4")

            bundle, report = run_session(
                output_dir=out_dir,
                pairs=15,
                competitive=True,
                cgroup_parent=Path(tmp) / "unused",
                pinned_identities=PINNED_IDENTITIES,
                agent_ext4=dummy_disk,
                trial_timeout_s=180,
                session_budget_s=60,  # smaller than 1 trial_timeout_s => stops before Pair 1
                upload_reserve_s=420,
                trial_executor=lambda item, _o, _b: self.fail("should not launch trial inside upload reserve"),
            )
            self.assertEqual(bundle["session_status"], "DEADLINE_RESERVE_STOP")
            self.assertIsNotNone(bundle["deadline_stop_reason"])
            self.assertEqual(bundle["declared_pairs"], 15)
            self.assertEqual(bundle["declared_trials"], 30)
            self.assertEqual(len(bundle["trials"]), 30)
            self.assertEqual(bundle["checkpoint_state"]["unattempted_trials"], 30)
            self.assertFalse(report["valid"])
            self.assertEqual(report["summary"]["declared_trials"], 30)
            self.assertEqual(report["summary"]["status_counts"].get("UNATTEMPTED"), 30)

    def test_18_registered_workflow_path_used(self) -> None:
        repo_root = SCRIPT_DIR.parent
        wf_dir = repo_root / ".github" / "workflows"
        registered = wf_dir / "frontier-vii-c9398b3f-coding-agent-v3.yml"
        unregistered = wf_dir / "frontier-xi-c9398b3f-calc-repo-paired.yml"
        self.assertTrue(registered.is_file(), "must reuse registered workflow path")
        self.assertFalse(unregistered.exists(), "must not keep unregistered workflow file")
        content = registered.read_text(encoding="utf-8")
        self.assertIn("timeout-minutes: 39", content)
        self.assertIn("--session-budget-s 2280", content)
        self.assertIn("--upload-reserve-s 420", content)
        self.assertIn("--trial-timeout-s 180", content)
        self.assertIn("if: always()", content)
        self.assertIn("frontier11-calc-repo/validator.py", content)

    def test_19_direct_write_eacces_captures_exact_errno(self) -> None:
        import errno as _errno
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "trial_cg"
            cg.mkdir()
            (cg / "cgroup.procs").write_text("", encoding="utf-8")

            def fail_eacces(self_path, *_args, **_kwargs):
                if self_path.name == "cgroup.procs":
                    raise PermissionError(_errno.EACCES, "Permission denied")
                return 0

            with mock.patch.object(Path, "write_text", fail_eacces):
                res = _place_pid_in_cgroup(
                    12345,
                    cg,
                    allow_sudo_fallback=False,
                    verify_proc_cgroup=False,
                )
            self.assertFalse(res["placed"])
            self.assertEqual(res["direct_errno"], _errno.EACCES)
            self.assertEqual(res["direct_errno_name"], "EACCES")
            self.assertEqual(res["final_errno"], _errno.EACCES)
            self.assertIn("Permission denied", res["error_detail"])

    def test_20_sync_pipe_blocks_exec_on_failed_placement(self) -> None:
        import errno as _errno
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "trial_cg"
            cg.mkdir()
            (cg / "cgroup.procs").write_text("", encoding="utf-8")
            marker = Path(tmp) / "should_not_exist.txt"

            fake_fail = {
                "placed": False,
                "method": "direct_write",
                "direct_errno": _errno.EACCES,
                "direct_errno_name": "EACCES",
                "final_errno": _errno.EACCES,
                "final_errno_name": "EACCES",
                "error_detail": "direct write denied: EACCES",
                "in_cgroup_procs": False,
                "proc_cgroup_match": False,
            }
            with mock.patch("runner._place_pid_in_cgroup", return_value=fake_fail):
                rc, timed_out, _out, _err, _wall, cleanup, placement = _run_in_cgroup(
                    [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('RAN')"],
                    {},
                    cg,
                    timeout_s=5.0,
                    cleanup_grace_s=2.0,
                )
            self.assertFalse(marker.exists(), "trial command must NOT execute when placement fails")
            self.assertFalse(placement["placed"])
            self.assertEqual(placement["direct_errno"], _errno.EACCES)
            self.assertFalse(timed_out)
            self.assertTrue(cleanup["cleanup_confirmed"])

    def test_21_preflight_placement_failure_serializes_startup_error(self) -> None:
        import errno as _errno
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "cg_parent"
            parent.mkdir()
            (parent / "cgroup.controllers").write_text("cpu io memory\n", encoding="utf-8")
            (parent / "cgroup.subtree_control").write_text("cpu io memory\n", encoding="utf-8")
            out_dir = Path(tmp) / "out"
            dummy_disk = Path(tmp) / "agent.ext4"
            dummy_disk.write_bytes(b"ext4")

            fake_probe_fail = {
                "verified": False,
                "runner_uid": 1001,
                "runner_gid": 1001,
                "child_uid": None,
                "child_gid": None,
                "identity_match": False,
                "placement": {
                    "placed": False,
                    "method": "direct_write",
                    "direct_errno": _errno.EACCES,
                    "direct_errno_name": "EACCES",
                    "final_errno": _errno.EACCES,
                    "final_errno_name": "EACCES",
                    "error_detail": "direct write to cgroup.procs failed: [Errno 13] Permission denied",
                    "in_cgroup_procs": False,
                    "proc_cgroup_match": False,
                },
                "error_detail": "direct write to cgroup.procs failed: [Errno 13] Permission denied",
            }
            with mock.patch("runner.preflight_child_placement", return_value=fake_probe_fail):
                bundle, _report = run_session(
                    output_dir=out_dir,
                    pairs=15,
                    competitive=True,
                    cgroup_parent=parent,
                    pinned_identities=PINNED_IDENTITIES,
                    agent_ext4=dummy_disk,
                )

            saved = json.loads((out_dir / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["session_status"], "INCOMPLETE_HOLD")
            self.assertIsNotNone(saved["cgroup_parent_preflight"])
            self.assertIsNotNone(saved["cgroup_placement_preflight"])
            self.assertEqual(saved["startup_error"]["stage"], "cgroup_placement_preflight")
            self.assertEqual(saved["startup_error"]["errno"], _errno.EACCES)
            self.assertEqual(saved["startup_error"]["errno_name"], "EACCES")
            self.assertEqual(saved["checkpoint_state"]["unattempted_trials"], 30)
            self.assertTrue((out_dir / "placement-preflight.json").is_file())

    def test_22_workflow_does_not_relax_host_cgroup_permissions(self) -> None:
        wf = SCRIPT_DIR.parent / ".github" / "workflows" / "frontier-vii-c9398b3f-coding-agent-v3.yml"
        content = wf.read_text(encoding="utf-8")
        self.assertNotIn("chmod 777", content)
        self.assertNotIn("chmod a+w /sys/fs/cgroup/cgroup.procs", content)
        self.assertNotIn('chown -R "$(id -u):$(id -g)" /sys/fs/cgroup/cgroup.procs', content)
        self.assertIn("frontier11-c9398b3f-calc-repo-paired-v5-", content)

    def test_23_exact_proc_cgroup_path_rejects_suffix_match(self) -> None:
        from unittest import mock

        target = Path("/sys/fs/cgroup/frontier11/pair_01_expensive_trial_01")
        # Suffix match in a DIFFERENT parent must be REJECTED
        fake_wrong = "0::/other_parent/pair_01_expensive_trial_01\n"
        with mock.patch.object(Path, "read_text", return_value=fake_wrong):
            self.assertFalse(_proc_cgroup_matches(1234, target))
        # Exact path match must PASS
        fake_exact = "0::/frontier11/pair_01_expensive_trial_01\n"
        with mock.patch.object(Path, "read_text", return_value=fake_exact):
            self.assertTrue(_proc_cgroup_matches(1234, target))
        # Non-cgroup root path must fail closed (False)
        self.assertFalse(_proc_cgroup_matches(1234, Path("/tmp/not_a_cgroup/pair_01_expensive_trial_01")))

    def test_24_membership_read_error_never_counts_as_empty(self) -> None:
        import errno as _errno
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "trial_cg"
            cg.mkdir()
            (cg / "cgroup.procs").write_text("", encoding="utf-8")

            def fail_read(self_path, *_a, **_kw):
                if self_path.name == "cgroup.procs":
                    raise PermissionError(_errno.EACCES, "Permission denied")
                return ""

            with mock.patch.object(Path, "read_text", fail_read):
                pids, err = _read_cgroup_pids_strict(cg)
                self.assertIsNone(pids)
                self.assertIsNotNone(err)

                class FakeProc:
                    pid = 99999999
                    def poll(self):
                        return -9

                cleanup = _terminate_trial_group(FakeProc(), cg, grace_s=0.15)
                self.assertFalse(cleanup["cleanup_confirmed"])
                self.assertIsNone(cleanup["remaining_pids"])
                self.assertIsNotNone(cleanup["cgroup_read_error"])

    def test_25_bounded_sudo_placement_timeout_fails_closed(self) -> None:
        import errno as _errno
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "trial_cg"
            cg.mkdir()
            (cg / "cgroup.procs").write_text("", encoding="utf-8")

            def fail_eacces(self_path, *_a, **_kw):
                if self_path.name == "cgroup.procs":
                    raise PermissionError(_errno.EACCES, "Permission denied")
                return 0

            with (
                mock.patch.object(Path, "write_text", fail_eacces),
                mock.patch("runner.shutil.which", return_value="/usr/bin/sudo"),
                mock.patch(
                    "runner.subprocess.run",
                    side_effect=subprocess.TimeoutExpired(cmd=["sudo", "-n", "tee"], timeout=0.5),
                ),
            ):
                res = _place_pid_in_cgroup(
                    12345,
                    cg,
                    allow_sudo_fallback=True,
                    verify_proc_cgroup=False,
                    placement_timeout_s=0.5,
                )
            self.assertFalse(res["placed"])
            self.assertIn("timed out", res["error_detail"])
            self.assertEqual(res["direct_errno"], _errno.EACCES)

    def test_26_validator_rejects_missing_or_failed_placement_cleanup_receipts(self) -> None:
        # Missing placement receipt
        b1 = make_valid_bundle(15)
        del b1["trials"][0]["placement"]
        r1 = validate_bundle(b1, competitive=True)
        self.assertFalse(r1["valid"])
        self.assertTrue(any("missing placement receipt" in e for e in r1["errors"]))

        # Null remaining_pids (read error disguised as empty)
        b2 = make_valid_bundle(15)
        b2["trials"][0]["cleanup"]["remaining_pids"] = None
        r2 = validate_bundle(b2, competitive=True)
        self.assertFalse(r2["valid"])
        self.assertTrue(any("remaining_pids must be []" in e for e in r2["errors"]))

        # Non-null cgroup_read_error
        b3 = make_valid_bundle(15)
        b3["trials"][0]["cleanup"]["cgroup_read_error"] = "EACCES"
        r3 = validate_bundle(b3, competitive=True)
        self.assertFalse(r3["valid"])
        self.assertTrue(any("cgroup_read_error must be null" in e for e in r3["errors"]))

        # Failed in_cgroup_procs
        b4 = make_valid_bundle(15)
        b4["trials"][0]["placement"]["in_cgroup_procs"] = False
        r4 = validate_bundle(b4, competitive=True)
        self.assertFalse(r4["valid"])
        self.assertTrue(any("in_cgroup_procs must be True" in e for e in r4["errors"]))

    def test_27_startup_failure_distinguished_from_executed_and_unattempted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            dummy_disk = Path(tmp) / "agent.ext4"
            dummy_disk.write_bytes(b"ext4")

            def mock_exec(item: dict, _o: Path, _b: dict) -> dict:
                rec = map_raw_producer_to_trial(
                    item,
                    None,
                    exit_code=None,
                    timed_out=False,
                    disk_clone_ms=4.0,
                    runner_subprocess_wall_ms=10.0,
                    cgroup_verification=make_valid_cgroup_verification(item["trial_id"]),
                    cgroup_counters=make_valid_cgroup_counters(),
                    competitive=True,
                )
                rec["status"] = "INCOMPLETE_HOLD"
                rec["trial_execution_state"] = "STARTUP_FAILED"
                return rec

            bundle, _report = run_session(
                output_dir=out_dir,
                pairs=15,
                competitive=True,
                cgroup_parent=Path(tmp) / "unused",
                pinned_identities=PINNED_IDENTITIES,
                agent_ext4=dummy_disk,
                trial_executor=mock_exec,
            )
            self.assertEqual(bundle["checkpoint_state"]["startup_failed_trials"], 30)
            self.assertEqual(bundle["checkpoint_state"]["executed_trials"], 0)
            self.assertEqual(len(bundle["trials"]), 30)

    def test_28_runner_startup_overhead_separated_from_producer_lifecycle(self) -> None:
        b = make_valid_bundle(15)
        t0 = b["trials"][0]
        # Producer total_wall_ms must remain disjoint and separate from placement/cleanup overhead
        self.assertIn("disk_clone_ms", t0["timing"])
        self.assertIn("placement_elapsed_ms", t0["placement"])
        self.assertIn("cleanup_elapsed_ms", t0["cleanup"])
        self.assertNotEqual(t0["timing"]["producer_total_wall_ms"], t0["timing"]["disk_clone_ms"])

    def test_29_normal_exit_verifies_pgroup_and_fails_closed_on_read_error(self) -> None:
        from unittest import mock

        with mock.patch(
            "runner._live_pgroup_pids_strict",
            return_value=(None, "/proc/1234/stat read error (EACCES): Permission denied"),
        ):
            rc, timed_out, stdout, _stderr, _wall, cleanup, placement = _run_in_cgroup(
                [sys.executable, "-c", "print('ok')"],
                {},
                None,
                timeout_s=5.0,
            )
        self.assertEqual(rc, 0)
        self.assertFalse(timed_out)
        self.assertEqual(stdout.strip(), "ok")
        self.assertTrue(placement["placed"])
        self.assertFalse(cleanup["cleanup_confirmed"])
        self.assertFalse(cleanup["process_group_empty"])
        self.assertEqual(cleanup["cleanup_method"], "read_error_fail_closed")
        self.assertIn("EACCES", cleanup["cgroup_read_error"])

        # Normal exit when pgroup still reports a live stray PID must invoke _terminate_trial_group
        with (
            mock.patch("runner._live_pgroup_pids_strict", side_effect=[([4242], None), ([], None)]),
            mock.patch("runner._terminate_trial_group", return_value={
                "cleanup_confirmed": True,
                "cleanup_method": "process_group_sigkill",
                "process_group_empty": True,
                "remaining_pids": [],
                "cgroup_read_error": None,
                "cleanup_elapsed_ms": 1.2,
            }) as mock_term,
        ):
            rc2, _to2, _out2, _err2, _w2, cleanup2, _pl2 = _run_in_cgroup(
                [sys.executable, "-c", "print('stray')"],
                {},
                None,
                timeout_s=5.0,
            )
        self.assertEqual(rc2, 0)
        self.assertEqual(mock_term.call_count, 1)
        self.assertEqual(cleanup2["cleanup_method"], "process_group_sigkill")

    def test_30_unreadable_proc_stat_never_returns_empty(self) -> None:
        import errno as _errno
        from unittest import mock

        fake_entry = Path("/proc/54321")

        def fail_eacces(self_path, *_a, **_kw):
            if self_path == fake_entry / "stat":
                raise PermissionError(_errno.EACCES, "Permission denied")
            return ""

        with (
            mock.patch.object(Path, "is_dir", return_value=True),
            mock.patch.object(Path, "iterdir", return_value=[fake_entry]),
            mock.patch.object(Path, "read_text", fail_eacces),
        ):
            pids, err = _live_pgroup_pids_strict(54321)
        self.assertIsNone(pids)
        self.assertIsNotNone(err)
        self.assertIn("EACCES", err)

        # FileNotFoundError (process vanished mid-scan) must remain a safe skip
        def fail_enoent(self_path, *_a, **_kw):
            if self_path == fake_entry / "stat":
                raise FileNotFoundError(_errno.ENOENT, "No such file or directory")
            return ""

        with (
            mock.patch.object(Path, "is_dir", return_value=True),
            mock.patch.object(Path, "iterdir", return_value=[fake_entry]),
            mock.patch.object(Path, "read_text", fail_enoent),
        ):
            pids_ok, err_ok = _live_pgroup_pids_strict(54321)
        self.assertEqual(pids_ok, [])
        self.assertIsNone(err_ok)

    def test_31_preflight_startup_exception_writes_terminal_receipt(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            dummy_disk = Path(tmp) / "agent.ext4"
            dummy_disk.write_bytes(b"ext4")
            parent = Path(tmp) / "cg_parent"
            parent.mkdir()
            with (
                mock.patch(
                    "runner.verify_cgroup_parent",
                    return_value={
                        "parent_path": str(parent),
                        "parent_controllers": ["cpu", "io", "memory"],
                        "parent_subtree_control": ["cpu", "io", "memory"],
                        "required_controllers": ["cpu", "io", "memory"],
                        "parent_verified": True,
                        "missing_controllers": [],
                    },
                ),
                mock.patch(
                    "runner.preflight_child_placement",
                    side_effect=RuntimeError("synthetic preflight crash"),
                ),
            ):
                bundle, _report = run_session(
                    output_dir=out_dir,
                    pairs=15,
                    competitive=True,
                    cgroup_parent=parent,
                    pinned_identities=PINNED_IDENTITIES,
                    agent_ext4=dummy_disk,
                )

            self.assertEqual(bundle["session_status"], "INCOMPLETE_HOLD")
            self.assertIsNotNone(bundle.get("session_finished_at_utc"))
            self.assertEqual(bundle["startup_error"]["stage"], "cgroup_placement_preflight")
            self.assertIn("synthetic preflight crash", bundle["startup_error"]["message"])
            self.assertTrue((out_dir / "placement-preflight.json").is_file())
            self.assertTrue((out_dir / "bundle.json").is_file())
            self.assertTrue((out_dir / "summary.json").is_file())
            disk_bundle = json.loads((out_dir / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(disk_bundle["session_status"], "INCOMPLETE_HOLD")
            self.assertEqual(len(disk_bundle["trials"]), 30)
            self.assertEqual(disk_bundle["checkpoint_state"]["unattempted_trials"], 30)

    def test_32_persistence_rejects_wrong_path_and_unchanged_disk(self) -> None:
        # Negative 1: wrong path (/final_state.txt instead of /workspace/final_state.txt)
        b1 = make_valid_bundle(15)
        b1["trials"][1]["verification"]["host_disk_persistence_verification"]["independent_verification"]["checked_fs_path"] = "/final_state.txt"
        r1 = validate_bundle(b1, competitive=True)
        self.assertFalse(r1["valid"])
        self.assertTrue(any("/workspace/final_state.txt" in e for e in r1["errors"]))

        # Negative 2: unchanged input disk (disk_mutated_from_input=False)
        b2 = make_valid_bundle(15)
        b2["trials"][1]["verification"]["host_disk_persistence_verification"]["independent_verification"]["disk_mutated_from_input"] = False
        r2 = validate_bundle(b2, competitive=True)
        self.assertFalse(r2["valid"])
        self.assertTrue(any("disk_mutated_from_input=True" in e for e in r2["errors"]))

    def test_33_persistence_rejects_contradiction_and_missing_transcript(self) -> None:
        # Negative 1: producer reports True, independent reports False/FAILED
        b1 = make_valid_bundle(15)
        ind = b1["trials"][1]["verification"]["host_disk_persistence_verification"]["independent_verification"]
        ind["status"] = "FAILED"
        ind["verified"] = False
        ind["marker_matched"] = False
        r1 = validate_bundle(b1, competitive=True)
        self.assertFalse(r1["valid"])
        self.assertTrue(any("contradictory persistence evidence" in e for e in r1["errors"]))

        # Negative 2: VERIFIED without valid stdout transcript
        b2 = make_valid_bundle(15)
        b2["trials"][1]["verification"]["host_disk_persistence_verification"]["independent_verification"]["stdout"] = ""
        r2 = validate_bundle(b2, competitive=True)
        self.assertFalse(r2["valid"])
        self.assertTrue(any("missing valid debugfs transcript" in e for e in r2["errors"]))

    def test_34_frozen_expensive_unavailable_independent_verification_fails_strict_competitive(self) -> None:
        # Frozen c9398b3f Expensive deletes its internal work_disk: must NOT pass strict --competitive
        schedule = build_schedule(15)
        trials = []
        for item in schedule:
            raw = make_raw_producer(item["engine"])
            indep = None if item["engine"] == "expensive" else {
                "trial_id": item["trial_id"],
                "engine": item["engine"],
                "status": "VERIFIED",
                "verified": True,
                "method": "independent_debugfs_cat",
                "disk_path_checked": f"/tmp/{item['trial_id']}_final.ext4",
                "disk_sha256": "22" * 32,
                "input_disk_sha256": PINNED_IDENTITIES["agent_ext4_sha256"],
                "disk_mutated_from_input": True,
                "checked_fs_path": "/workspace/final_state.txt",
                "command": ["debugfs", "-R", "cat /workspace/final_state.txt", f"/tmp/{item['trial_id']}_final.ext4"],
                "exit_code": 0,
                "stdout": "AGENT_PERSIST_MARKER_OK\n",
                "stderr": "",
                "marker_expected": "AGENT_PERSIST_MARKER_OK",
                "marker_matched": True,
                "elapsed_ms": 2.5,
            }
            t = map_raw_producer_to_trial(
                item,
                raw,
                exit_code=0,
                timed_out=False,
                disk_clone_ms=6.0,
                runner_subprocess_wall_ms=raw["total_wall_ms"] + 5.0,
                cgroup_verification=make_valid_cgroup_verification(item["trial_id"]),
                cgroup_counters=make_valid_cgroup_counters(),
                competitive=True,
                independent_persistence_receipt=indep,
            )
            t["trial_execution_state"] = "EXECUTED"
            t["placement"] = {
                "placed": True, "method": "direct_write", "direct_errno": None, "direct_errno_name": None,
                "final_errno": None, "final_errno_name": None, "error_detail": None,
                "in_cgroup_procs": True, "proc_cgroup_match": True, "placement_elapsed_ms": 1.0,
            }
            t["cleanup"] = {
                "cleanup_confirmed": True, "cleanup_method": "clean_exit_verified",
                "process_group_empty": True, "remaining_pids": [], "cgroup_read_error": None, "cleanup_elapsed_ms": 0.4,
            }
            trials.append(t)
        bundle = {
            "schema_version": SCHEMA_VERSION,
            "session_status": "FINISHED",
            "competitive": True,
            "declared_pairs": 15,
            "declared_trials": 30,
            "resource_contract": {"vcpus": 1, "memory_mib": 256},
            "pinned_identities": PINNED_IDENTITIES,
            "trials": trials,
        }
        # Strict competitive rejects unverified frozen binary
        r_comp = validate_bundle(bundle, competitive=True)
        self.assertFalse(r_comp["valid"])
        self.assertTrue(any("UNAVAILABLE_FROZEN_BINARY" in e for e in r_comp["errors"]))
        # Non-competitive schema validation still preserves the limitation transparently
        r_non = validate_bundle(bundle, competitive=False)
        self.assertTrue(r_non["valid"], r_non["errors"])

    def test_35_reject_memory_peak_as_residency_and_overlapping_composite_cost(self) -> None:
        b1 = make_valid_bundle(15)
        b1["trials"][0]["accounting"]["memory_peak_is_residency_time"] = True
        r1 = validate_bundle(b1, competitive=True)
        self.assertFalse(r1["valid"])
        self.assertTrue(any("memory residency time" in e for e in r1["errors"]))

        b2 = make_valid_bundle(15)
        b2["trials"][0]["accounting"]["composite_cost_usd"] = 0.00042
        r2 = validate_bundle(b2, competitive=True)
        self.assertFalse(r2["valid"])
        self.assertTrue(any("composite_cost_usd is forbidden" in e for e in r2["errors"]))

        b3 = make_valid_bundle(15)
        b3["trials"][0]["timing"]["end_to_end_trial_wall_ms"] = 100.0
        r3 = validate_bundle(b3, competitive=True)
        self.assertFalse(r3["valid"])
        self.assertTrue(any("end_to_end_trial_wall_ms" in e for e in r3["errors"]))

    def test_36_verify_ext4_debugfs_positive_and_negative_transcripts(self) -> None:
        from unittest import mock
        from runner import _verify_ext4_debugfs

        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "final.ext4"
            disk.write_bytes(b"mutated-ext4-bytes")
            fake_ok = subprocess.CompletedProcess(
                args=["debugfs"], returncode=0, stdout="AGENT_PERSIST_MARKER_OK\n", stderr="debugfs 1.47.0\n"
            )
            with (
                mock.patch("runner.shutil.which", return_value="/sbin/debugfs"),
                mock.patch("runner.subprocess.run", return_value=fake_ok) as m_run,
            ):
                rec = _verify_ext4_debugfs(disk, input_disk_sha256="00" * 32)
            self.assertEqual(rec["status"], "VERIFIED")
            self.assertTrue(rec["verified"])
            self.assertTrue(rec["disk_mutated_from_input"])
            self.assertEqual(rec["checked_fs_path"], "/workspace/final_state.txt")
            self.assertIn("cat /workspace/final_state.txt", m_run.call_args[0][0])

            # Same SHA-256 as input disk must FAIL (proves unchanged input disk is rejected)
            with (
                mock.patch("runner.shutil.which", return_value="/sbin/debugfs"),
                mock.patch("runner.subprocess.run", return_value=fake_ok),
            ):
                rec_same = _verify_ext4_debugfs(disk, input_disk_sha256=rec["disk_sha256"])
            self.assertEqual(rec_same["status"], "FAILED")
            self.assertFalse(rec_same["verified"])
            self.assertFalse(rec_same["disk_mutated_from_input"])

    def test_37_reproduce_medians_computes_exact_30_trial_medians(self) -> None:
        from reproduce_medians import compute_medians_from_bundle

        b = make_valid_bundle(15)
        res = compute_medians_from_bundle(b)
        self.assertEqual(res["total_trials_in_bundle"], 30)
        self.assertEqual(res["completed_counts"], {"expensive": 15, "firecracker": 15})
        self.assertEqual(res["medians"]["expensive"]["useful_work_wall_ms"], 494.0)
        self.assertEqual(res["medians"]["firecracker"]["useful_work_wall_ms"], 494.0)
        self.assertEqual(res["medians"]["expensive"]["trial_host_cpu_ms"], 412.5)

    def test_38_producer_assertion_alone_cannot_establish_independent_persistence(self) -> None:
        # map_raw_producer_to_trial no longer accepts a boolean synthesis shim
        import inspect

        sig = inspect.signature(map_raw_producer_to_trial)
        self.assertNotIn("runner_post_trial_debugfs_verified", sig.parameters)

        # Even if producer_reported=True, omitting independent_persistence_receipt yields UNAVAILABLE
        item = build_schedule(1)[1]  # firecracker
        raw = make_raw_producer("firecracker")
        rec = map_raw_producer_to_trial(
            item,
            raw,
            exit_code=0,
            timed_out=False,
            disk_clone_ms=5.0,
            runner_subprocess_wall_ms=raw["total_wall_ms"] + 5.0,
            cgroup_verification=make_valid_cgroup_verification(item["trial_id"]),
            cgroup_counters=make_valid_cgroup_counters(),
            competitive=True,
        )
        ind = rec["verification"]["host_disk_persistence_verification"]["independent_verification"]
        self.assertEqual(ind["status"], "UNAVAILABLE")
        self.assertIsNone(ind["verified"])

        # Cross-trial receipt forgery (wrong trial_id) must be rejected by validator
        b = make_valid_bundle(15)
        b["trials"][0]["verification"]["host_disk_persistence_verification"]["independent_verification"]["trial_id"] = "pair_99_forged"
        r = validate_bundle(b, competitive=True)
        self.assertFalse(r["valid"])
        self.assertTrue(any("trial_id mismatch" in e for e in r["errors"]))

    def test_39_incomplete_resource_measurements_cannot_claim_complete_accounting(self) -> None:
        from runner import _checked_delta_ms, _checked_delta_int

        # Negative counter deltas must never be clamped to 0
        val_ms, st_ms = _checked_delta_ms(100.0, 95.0)
        self.assertIsNone(val_ms)
        self.assertEqual(st_ms, "INVALID_NEGATIVE_DELTA")
        val_int, st_int = _checked_delta_int(500, 400)
        self.assertIsNone(val_int)
        self.assertEqual(st_int, "INVALID_NEGATIVE_DELTA")

        # Claiming all_scopes_complete=True while any scope has null counters must fail validation
        b = make_valid_bundle(15)
        b["trials"][0]["lifecycle_accounting"]["accounting_completeness"]["all_scopes_complete"] = True
        r = validate_bundle(b, competitive=True)
        self.assertFalse(r["valid"])
        self.assertTrue(any("claims all_scopes_complete=True" in e for e in r["errors"]))

    def test_40_cleanup_failure_cannot_produce_finished_terminal_receipt(self) -> None:
        b = make_valid_bundle(15)
        b["session_status"] = "FINISHED"
        b["cleanup_hold_reason"] = "TRIAL_CLEANUP_NOT_CONFIRMED: pair_01"
        r = validate_bundle(b, competitive=True)
        self.assertFalse(r["valid"])
        self.assertTrue(any("session_status cannot be FINISHED" in e for e in r["errors"]))

    def test_41_instrumented_binary_identity_must_not_alias_frozen_commit(self) -> None:
        b = make_valid_bundle(15)
        b["pinned_identities"] = dict(PINNED_IDENTITIES)
        # Aliasing frozen commit must fail
        b["pinned_identities"]["expensive_instrumentation_commit"] = PINNED_IDENTITIES["expensive_commit"]
        b["pinned_identities"]["expensive_binary_sha256"] = "aa" * 32
        r_bad = validate_bundle(b, competitive=True)
        self.assertFalse(r_bad["valid"])
        self.assertTrue(any("must be distinct from frozen expensive_commit" in e for e in r_bad["errors"]))

        # Distinct instrumentation commit + 64-hex binary digest passes
        b["pinned_identities"]["expensive_instrumentation_commit"] = "99" * 20
        r_ok = validate_bundle(b, competitive=True)
        self.assertTrue(r_ok["valid"], r_ok["errors"])

    def test_42_historical_reproducer_rejects_incomplete_or_altered_evidence(self) -> None:
        from reproduce_medians import compute_medians_from_bundle

        # Missing 1 trial (29 instead of 30) must be rejected
        b_short = make_valid_bundle(15)
        b_short["trials"].pop()
        r_short = compute_medians_from_bundle(b_short, verify_v51_authoritative=False)
        self.assertFalse(r_short["valid"])
        self.assertTrue(any("expected exactly 30 trials" in e for e in r_short["errors"]))

        # Authoritative v5.1 median check rejects synthetic non-matching medians
        b_syn = make_valid_bundle(15)
        r_syn = compute_medians_from_bundle(b_syn, verify_v51_authoritative=True)
        self.assertFalse(r_syn["valid"])
        self.assertTrue(any("useful_work_wall_ms" in e for e in r_syn["errors"]))


    def _build_cli_fixture_tree(
        self,
        root: Path,
        *,
        expensive_script_body: str,
        fc_script_body: str | None = None,
    ) -> dict[str, Any]:
        """Create a minimal verified inputs/assets/fixture tree for real runner.main() CLI tests."""
        import hashlib
        import stat
        import sys
        sys.path.insert(0, str(SCRIPT_DIR.parent / "frontier7-c9398b3f"))
        from handoff import CFG  # noqa: E402

        inp = root / "inputs"
        assets = root / "assets"
        fix_ev = root / "fixture-ev"
        out = root / "out"
        comp_dir = inp / "comparison-v1"
        for d in (inp, assets, fix_ev, comp_dir):
            d.mkdir(parents=True, exist_ok=True)

        kernel = assets / "vmlinux"
        kernel.write_bytes(b"fake-kernel-for-cli-test")
        fc_bin = assets / "firecracker"
        fc_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        fc_bin.chmod(0o755)

        initramfs = comp_dir / "comparison-initramfs-v1.cpio.gz"
        initramfs.write_bytes(b"fake-initramfs-for-cli-test")

        agent_disk = inp / "agent.ext4"
        agent_disk.write_bytes(b"BASE_AGENT_DISK_BYTES_V54" * 64)
        agent_sha = hashlib.sha256(agent_disk.read_bytes()).hexdigest()
        (fix_ev / "fixture.sha256").write_text(f"{agent_sha}  agent.ext4\n", encoding="utf-8")
        (fix_ev / "fixture-packages.json").write_text(
            json.dumps({"repo_sha256": "cae30af3c43682231e26730a1f99ff5158e34ee07c3cc1468886e1373c24c693"}),
            encoding="utf-8",
        )

        exp_bin = root / "instrumented_coding_agent_eval"
        exp_bin.write_text(expensive_script_body, encoding="utf-8")
        exp_bin.chmod(exp_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        exp_sha = hashlib.sha256(exp_bin.read_bytes()).hexdigest()

        return {
            "inp": inp,
            "assets": assets,
            "fix_ev": fix_ev,
            "out": out,
            "exp_bin": exp_bin,
            "exp_sha": exp_sha,
            "agent_sha": agent_sha,
            "frozen_commit": CFG["engine_commit"],
            "instr_commit": "f5f5954c45a46c21f769f616594cad1250677a89",
        }

    def test_43_cli_main_end_to_end_instrumented_executable_binding_and_retention(self) -> None:
        """Real CLI runner.main() test proving intended binary, digest, commit, and EXPENSIVE_RETAIN_WORK_DISK reach trial."""
        import runner as runner_mod
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            probe_log = root / "expensive_invocations.jsonl"
            def _scale_raw(raw: dict[str, Any], factor: float = 0.01) -> dict[str, Any]:
                r = copy.deepcopy(raw)
                for k, v in list(r.items()):
                    if k.endswith("_ms") and isinstance(v, (int, float)):
                        r[k] = round(v * factor, 3)
                for s in r.get("steps", []):
                    if isinstance(s.get("elapsed_ms"), (int, float)):
                        s["elapsed_ms"] = round(s["elapsed_ms"] * factor, 3)
                return r

            raw_exp = _scale_raw(make_raw_producer("expensive"))
            raw_fc = _scale_raw(make_raw_producer("firecracker"))

            exp_script = f"""#!/usr/bin/env python3
import json, os, pathlib, shutil
retain = os.environ.get("EXPENSIVE_RETAIN_WORK_DISK")
inp_disk = os.environ.get("EXPENSIVE_AGENT_DISK")
with open({str(probe_log)!r}, "a", encoding="utf-8") as f:
    f.write(json.dumps({{"retain": retain, "inp_disk": inp_disk}}) + "\\n")
if retain and inp_disk:
    shutil.copyfile(inp_disk, retain)
    with open(retain, "ab") as rf:
        rf.write(b"\\nAGENT_PERSIST_MARKER_OK\\n")
print({repr(json.dumps(raw_exp))})
"""
            fx = self._build_cli_fixture_tree(root, expensive_script_body=exp_script)

            # Fake cgroup parent directory
            cg_parent = root / "cg_parent"
            cg_parent.mkdir()
            (cg_parent / "cgroup.controllers").write_text("cpu memory io\n", encoding="utf-8")
            (cg_parent / "cgroup.subtree_control").write_text("cpu memory io\n", encoding="utf-8")

            def fake_prepare_trial_cgroup(parent: Path, tid: str) -> dict[str, Any]:
                cdir = parent / tid
                cdir.mkdir(parents=True, exist_ok=True)
                (cdir / "cgroup.controllers").write_text("cpu memory io\n", encoding="utf-8")
                (cdir / "cgroup.procs").write_text("", encoding="utf-8")
                (cdir / "cpu.stat").write_text("usage_usec 120000\nuser_usec 80000\nsystem_usec 40000\n", encoding="utf-8")
                (cdir / "memory.peak").write_text("104857600\n", encoding="utf-8")
                (cdir / "memory.events").write_text("oom 0\noom_kill 0\n", encoding="utf-8")
                (cdir / "io.stat").write_text("8:0 rbytes=4096 wbytes=8192 rios=1 wios=1\n", encoding="utf-8")
                return {
                    "parent_path": str(parent),
                    "child_path": str(cdir),
                    "required_controllers": ["cpu", "memory", "io"],
                    "parent_controllers": ["cpu", "memory", "io"],
                    "parent_subtree_control": ["cpu", "memory", "io"],
                    "child_controllers": ["cpu", "memory", "io"],
                    "missing_controllers": [],
                    "parent_verified": True,
                    "child_verified": True,
                    "verified": True,
                }

            def fake_place(pid, child_cgroup, **_kw):
                return {
                    "placed": True,
                    "method": "direct_write",
                    "direct_errno": None,
                    "direct_errno_name": None,
                    "final_errno": None,
                    "final_errno_name": None,
                    "error_detail": None,
                    "in_cgroup_procs": True,
                    "proc_cgroup_match": True,
                    "placement_elapsed_ms": 0.4,
                }

            def fake_verify_debugfs(disk_path: Path, *, trial_id=None, engine=None, guest_rel_path="/workspace/final_state.txt", input_disk_sha256=None):
                if not disk_path.is_file():
                    return {
                        "trial_id": trial_id,
                        "engine": engine,
                        "status": "FAILED",
                        "verified": False,
                        "method": "independent_debugfs_cat",
                        "disk_path_checked": str(disk_path),
                        "disk_sha256": None,
                        "input_disk_sha256": input_disk_sha256,
                        "disk_mutated_from_input": None,
                        "checked_fs_path": guest_rel_path,
                        "command": ["debugfs", "-R", f"cat {guest_rel_path}", str(disk_path)],
                        "exit_code": None,
                        "stdout": "",
                        "stderr": f"final working disk missing: {disk_path}",
                        "marker_expected": "AGENT_PERSIST_MARKER_OK",
                        "marker_matched": False,
                        "elapsed_ms": 0.5,
                    }
                d_sha = runner_mod.sha256_file(disk_path)
                mutated = d_sha != input_disk_sha256
                has_marker = b"AGENT_PERSIST_MARKER_OK" in disk_path.read_bytes()
                ok = bool(mutated and has_marker)
                return {
                    "trial_id": trial_id,
                    "engine": engine,
                    "status": "VERIFIED" if ok else "FAILED",
                    "verified": ok,
                    "method": "independent_debugfs_cat",
                    "disk_path_checked": str(disk_path),
                    "disk_sha256": d_sha,
                    "input_disk_sha256": input_disk_sha256,
                    "disk_mutated_from_input": mutated,
                    "checked_fs_path": guest_rel_path,
                    "command": ["debugfs", "-R", f"cat {guest_rel_path}", str(disk_path)],
                    "exit_code": 0 if ok else 1,
                    "stdout": "AGENT_PERSIST_MARKER_OK\n" if ok else "",
                    "stderr": "",
                    "marker_expected": "AGENT_PERSIST_MARKER_OK",
                    "marker_matched": has_marker,
                    "elapsed_ms": 1.2,
                }

            # Stub Firecracker wrapper script in temp dir
            fc_wrapper = root / "fake_fc_wrapper.py"
            fc_wrapper.write_text(
                f"""#!/usr/bin/env python3
import argparse, json, pathlib, shutil
p = argparse.ArgumentParser()
p.add_argument("--firecracker-bin")
p.add_argument("--kernel")
p.add_argument("--initramfs")
p.add_argument("--disk")
p.add_argument("--output")
p.add_argument("--retain-work-disk")
a = p.parse_args()
shutil.copyfile(a.disk, a.retain_work_disk)
with open(a.retain_work_disk, "ab") as rf:
    rf.write(b"\\nAGENT_PERSIST_MARKER_OK\\n")
pathlib.Path(a.output).write_text({repr(json.dumps(raw_fc))}, encoding="utf-8")
""",
                encoding="utf-8",
            )

            import handoff as handoff_mod

            with (
                mock.patch.object(handoff_mod, "checked", return_value=None),
                mock.patch.object(runner_mod, "prepare_trial_cgroup", side_effect=fake_prepare_trial_cgroup),
                mock.patch.object(runner_mod, "_place_pid_in_cgroup", side_effect=fake_place),
                mock.patch.object(runner_mod, "_verify_ext4_debugfs", side_effect=fake_verify_debugfs),
                mock.patch.object(runner_mod, "F7_DIR", root),
            ):
                (root / "scripts").mkdir(exist_ok=True)
                shutil.copyfile(fc_wrapper, root / "scripts" / "run-coding-agent-firecracker-v3.py")
                rc = runner_main(
                    [
                        "--inputs", str(fx["inp"]),
                        "--assets", str(fx["assets"]),
                        "--fixture-evidence", str(fx["fix_ev"]),
                        "--out", str(fx["out"]),
                        "--pairs", "1",
                        "--stage1-qualification",
                        "--expensive-bin", str(fx["exp_bin"]),
                        "--expensive-binary-sha256", fx["exp_sha"],
                        "--expensive-instrumentation-commit", fx["instr_commit"],
                        "--expensive-retain-work-disk",
                        "--cgroup-parent", str(cg_parent),
                    ]
                )

            self.assertEqual(rc, 0)
            # Confirm real executable was actually invoked with EXPENSIVE_RETAIN_WORK_DISK set
            invocations = [json.loads(line) for line in probe_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(invocations), 1)
            self.assertTrue(invocations[0]["retain"], "EXPENSIVE_RETAIN_WORK_DISK must be passed to actual binary")

            bundle = json.loads((fx["out"] / "bundle.json").read_text(encoding="utf-8"))
            summary = json.loads((fx["out"] / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["verdict"], "STAGE1_INTEGRATION_QUALIFIED")
            self.assertTrue(summary["valid"], summary["errors"])
            self.assertEqual(bundle["pinned_identities"]["expensive_binary_sha256"], fx["exp_sha"])
            self.assertEqual(bundle["pinned_identities"]["expensive_instrumentation_commit"], fx["instr_commit"])
            self.assertEqual(bundle["pinned_identities"]["expensive_commit"], fx["frozen_commit"])
            self.assertTrue(bundle["expensive_retain_work_disk"])
            self.assertTrue(bundle["instrumentation_overhead_disclosure"]["instrumented"])
            self.assertFalse(bundle["instrumentation_overhead_disclosure"]["engine_core_modified"])

            exp_trial = [t for t in bundle["trials"] if t["engine"] == "expensive"][0]
            self.assertEqual(exp_trial["executable_binding"]["binary_sha256"], fx["exp_sha"])
            self.assertEqual(exp_trial["executable_binding"]["instrumentation_commit"], fx["instr_commit"])
            self.assertTrue(exp_trial["executable_binding"]["retain_work_disk_env_set"])
            self.assertEqual(
                exp_trial["verification"]["host_disk_persistence_verification"]["independent_verification"]["status"],
                "VERIFIED",
            )

    def test_44_cli_main_halts_without_silent_fallback_on_missing_or_mismatched_inputs(self) -> None:
        """Missing or mismatched executable inputs must halt qualification without silent fallback to frozen archive."""
        import handoff as handoff_mod
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = self._build_cli_fixture_tree(root, expensive_script_body="#!/bin/sh\nexit 0\n")
            base_args = [
                "--inputs", str(fx["inp"]),
                "--assets", str(fx["assets"]),
                "--fixture-evidence", str(fx["fix_ev"]),
                "--out", str(fx["out"]),
            ]

            with mock.patch.object(handoff_mod, "checked", return_value=None):
                # (a) --competitive without instrumented flags
                with self.assertRaisesRegex(ValueError, "refusing silent fallback"):
                    runner_main([*base_args, "--pairs", "15", "--competitive"])

                # (b) --stage1-qualification without --expensive-retain-work-disk
                with self.assertRaisesRegex(ValueError, "requires --expensive-retain-work-disk"):
                    runner_main([
                        *base_args, "--pairs", "1", "--stage1-qualification",
                        "--expensive-bin", str(fx["exp_bin"]),
                        "--expensive-binary-sha256", fx["exp_sha"],
                        "--expensive-instrumentation-commit", fx["instr_commit"],
                    ])

                # (c) SHA-256 mismatch
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    runner_main([
                        *base_args, "--pairs", "1", "--stage1-qualification",
                        "--expensive-bin", str(fx["exp_bin"]),
                        "--expensive-binary-sha256", "00" * 32,
                        "--expensive-instrumentation-commit", fx["instr_commit"],
                        "--expensive-retain-work-disk",
                    ])

                # (d) Missing instrumentation commit
                with self.assertRaisesRegex(ValueError, "missing --expensive-instrumentation-commit"):
                    runner_main([
                        *base_args, "--pairs", "1", "--stage1-qualification",
                        "--expensive-bin", str(fx["exp_bin"]),
                        "--expensive-binary-sha256", fx["exp_sha"],
                        "--expensive-retain-work-disk",
                    ])

                # (e) Instrumentation commit aliasing frozen engine commit
                with self.assertRaisesRegex(ValueError, "must be distinct from frozen"):
                    runner_main([
                        *base_args, "--pairs", "1", "--stage1-qualification",
                        "--expensive-bin", str(fx["exp_bin"]),
                        "--expensive-binary-sha256", fx["exp_sha"],
                        "--expensive-instrumentation-commit", fx["frozen_commit"],
                        "--expensive-retain-work-disk",
                    ])

                # (f) Missing binary path
                with self.assertRaisesRegex(ValueError, "does not exist"):
                    runner_main([
                        *base_args, "--pairs", "1", "--stage1-qualification",
                        "--expensive-bin", str(root / "nonexistent_bin"),
                        "--expensive-binary-sha256", fx["exp_sha"],
                        "--expensive-instrumentation-commit", fx["instr_commit"],
                        "--expensive-retain-work-disk",
                    ])

                # (g) --expensive-retain-work-disk without --expensive-bin
                with self.assertRaisesRegex(ValueError, "missing --expensive-bin"):
                    runner_main([
                        *base_args, "--pairs", "1", "--expensive-retain-work-disk",
                    ])

    def test_45_cli_main_rejects_diagnostic_contamination_of_primary_cohort(self) -> None:
        """Diagnostic attribution sampling must stay isolated from primary competitive qualification."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fx = self._build_cli_fixture_tree(root, expensive_script_body="#!/bin/sh\nexit 0\n")
            base_args = [
                "--inputs", str(fx["inp"]),
                "--assets", str(fx["assets"]),
                "--fixture-evidence", str(fx["fix_ev"]),
                "--out", str(fx["out"]),
            ]
            with self.assertRaisesRegex(ValueError, "cannot combine --diagnostic-mode"):
                runner_main([*base_args, "--pairs", "15", "--competitive", "--diagnostic-mode"])
            with self.assertRaisesRegex(ValueError, "requires --diagnostic-mode"):
                runner_main([*base_args, "--pairs", "15", "--competitive", "--diagnostic-memory-stat-interval-ms", "25"])

        # Validator also rejects diagnostic_mode=True in strict competitive mode
        b = make_valid_bundle(15)
        b["diagnostic_mode"] = True
        r = validate_bundle(b, competitive=True)
        self.assertFalse(r["valid"])
        self.assertTrue(any("diagnostic_mode" in e for e in r["errors"]))

    def test_46_diagnostic_memory_stat_sampler_captures_bounded_samples(self) -> None:
        """Diagnostic sampler captures memory.stat & memory.current when enabled and emits 0 samples when disabled."""
        import runner as runner_mod
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            cg = Path(tmp) / "diag_cg"
            cg.mkdir()
            (cg / "cgroup.procs").write_text("", encoding="utf-8")
            (cg / "memory.current").write_text("52428800\n", encoding="utf-8")
            (cg / "memory.stat").write_text(
                "anon 31457280\nfile 16777216\nkernel 4194304\nslab 2097152\npgfault 1234\npgmajfault 3\n",
                encoding="utf-8",
            )
            fake_pl = {
                "placed": True, "method": "direct_write", "direct_errno": None, "direct_errno_name": None,
                "final_errno": None, "final_errno_name": None, "error_detail": None,
                "in_cgroup_procs": True, "proc_cgroup_match": True, "placement_elapsed_ms": 0.1,
            }
            samples: list[dict[str, Any]] = []
            with mock.patch.object(runner_mod, "_place_pid_in_cgroup", return_value=fake_pl):
                rc, timed_out, _out, _err, _wall, _cl, _pl = _run_in_cgroup(
                    [sys.executable, "-c", "import time; time.sleep(0.06)"],
                    os.environ.copy(),
                    cg,
                    timeout_s=5.0,
                    diagnostic_memory_stat_interval_ms=15,
                    diagnostic_samples_out=samples,
                )
            self.assertEqual(rc, 0)
            self.assertFalse(timed_out)
            self.assertGreaterEqual(len(samples), 1)
            summary = runner_mod._summarize_diagnostic_memory_samples(samples)
            self.assertEqual(summary["peak_anon"], 31457280)
            self.assertEqual(summary["peak_file"], 16777216)
            self.assertEqual(summary["final_pgfault"], 1234)

    def test_47_validator_stage1_vs_primary_competitive_and_overhead_disclosure(self) -> None:
        """Stage 1 1-pair bundle passes --stage1-qualification, fails --competitive, and enforces disclosure integrity."""
        b1 = make_valid_bundle(1)
        b1["pinned_identities"] = {
            **PINNED_IDENTITIES,
            "expensive_instrumentation_commit": "f5f5954c45a46c21f769f616594cad1250677a89",
            "expensive_binary_sha256": "16bb54ed51685c78b1a4cbf533c3365a34068e70e8d8b7b05c21fd8b1bcca803",
        }
        b1["expensive_retain_work_disk"] = True
        b1["instrumentation_overhead_disclosure"] = {
            "instrumented": True,
            "frozen_engine_commit": PINNED_IDENTITIES["expensive_commit"],
            "instrumentation_commit": "f5f5954c45a46c21f769f616594cad1250677a89",
            "binary_sha256": "16bb54ed51685c78b1a4cbf533c3365a34068e70e8d8b7b05c21fd8b1bcca803",
            "retain_work_disk_enabled": True,
            "overhead_sources": ["work_disk_fsync_sync_all", "explicit_work_disk_copy_to_EXPENSIVE_RETAIN_WORK_DISK"],
            "attribution_policy": "Disclose separately; do not attribute to frozen-engine regression.",
            "engine_core_modified": False,
        }
        r_s1 = validate_bundle(b1, competitive=False, stage1_qualification=True)
        self.assertTrue(r_s1["valid"], r_s1["errors"])
        self.assertEqual(r_s1["verdict"], "STAGE1_INTEGRATION_QUALIFIED")

        # 1-pair bundle must STILL fail primary --competitive (which requires 15 pairs)
        r_comp = validate_bundle(b1, competitive=True)
        self.assertFalse(r_comp["valid"])

        # Tampering engine_core_modified=True in disclosure must fail
        b_bad = copy.deepcopy(b1)
        b_bad["instrumentation_overhead_disclosure"]["engine_core_modified"] = True
        r_bad = validate_bundle(b_bad, competitive=False, stage1_qualification=True)
        self.assertFalse(r_bad["valid"])
        self.assertTrue(any("engine_core_modified" in e for e in r_bad["errors"]))

    def test_48_independent_receipt_failure_or_missing_disk_cannot_qualify(self) -> None:
        """If the instrumented binary omits writing EXPENSIVE_RETAIN_WORK_DISK, CLI qualification must fail closed."""
        import handoff as handoff_mod
        import runner as runner_mod
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw_exp = make_raw_producer("expensive")
            raw_fc = make_raw_producer("firecracker")
            # Expensive binary prints valid JSON but DOES NOT write EXPENSIVE_RETAIN_WORK_DISK
            exp_script = f"#!/usr/bin/env python3\nimport json\nprint({repr(json.dumps(raw_exp))})\n"
            fx = self._build_cli_fixture_tree(root, expensive_script_body=exp_script)

            cg_parent = root / "cg_parent"
            cg_parent.mkdir()
            (cg_parent / "cgroup.controllers").write_text("cpu memory io\n", encoding="utf-8")
            (cg_parent / "cgroup.subtree_control").write_text("cpu memory io\n", encoding="utf-8")

            def fake_prepare(parent: Path, tid: str) -> dict[str, Any]:
                cdir = parent / tid
                cdir.mkdir(parents=True, exist_ok=True)
                (cdir / "cgroup.controllers").write_text("cpu memory io\n", encoding="utf-8")
                (cdir / "cgroup.procs").write_text("", encoding="utf-8")
                (cdir / "cpu.stat").write_text("usage_usec 120000\nuser_usec 80000\nsystem_usec 40000\n", encoding="utf-8")
                (cdir / "memory.peak").write_text("104857600\n", encoding="utf-8")
                (cdir / "memory.events").write_text("oom 0\noom_kill 0\n", encoding="utf-8")
                (cdir / "io.stat").write_text("8:0 rbytes=4096 wbytes=8192 rios=1 wios=1\n", encoding="utf-8")
                return {
                    "parent_path": str(parent), "child_path": str(cdir),
                    "required_controllers": ["cpu", "memory", "io"],
                    "parent_controllers": ["cpu", "memory", "io"],
                    "parent_subtree_control": ["cpu", "memory", "io"],
                    "child_controllers": ["cpu", "memory", "io"],
                    "missing_controllers": [],
                    "parent_verified": True, "child_verified": True, "verified": True,
                }

            fake_pl = {
                "placed": True, "method": "direct_write", "direct_errno": None, "direct_errno_name": None,
                "final_errno": None, "final_errno_name": None, "error_detail": None,
                "in_cgroup_procs": True, "proc_cgroup_match": True, "placement_elapsed_ms": 0.2,
            }

            (root / "scripts").mkdir(exist_ok=True)
            (root / "scripts" / "run-coding-agent-firecracker-v3.py").write_text(
                f"""#!/usr/bin/env python3
import argparse, json, pathlib, shutil
p = argparse.ArgumentParser()
p.add_argument("--firecracker-bin"); p.add_argument("--kernel"); p.add_argument("--initramfs")
p.add_argument("--disk"); p.add_argument("--output"); p.add_argument("--retain-work-disk")
a = p.parse_args()
shutil.copyfile(a.disk, a.retain_work_disk)
with open(a.retain_work_disk, "ab") as rf:
    rf.write(b"\\nAGENT_PERSIST_MARKER_OK\\n")
pathlib.Path(a.output).write_text({repr(json.dumps(raw_fc))}, encoding="utf-8")
""",
                encoding="utf-8",
            )

            with (
                mock.patch.object(handoff_mod, "checked", return_value=None),
                mock.patch.object(runner_mod, "prepare_trial_cgroup", side_effect=fake_prepare),
                mock.patch.object(runner_mod, "_place_pid_in_cgroup", return_value=fake_pl),
                mock.patch.object(runner_mod, "F7_DIR", root),
            ):
                rc = runner_main(
                    [
                        "--inputs", str(fx["inp"]),
                        "--assets", str(fx["assets"]),
                        "--fixture-evidence", str(fx["fix_ev"]),
                        "--out", str(fx["out"]),
                        "--pairs", "1",
                        "--stage1-qualification",
                        "--expensive-bin", str(fx["exp_bin"]),
                        "--expensive-binary-sha256", fx["exp_sha"],
                        "--expensive-instrumentation-commit", fx["instr_commit"],
                        "--expensive-retain-work-disk",
                        "--cgroup-parent", str(cg_parent),
                    ]
                )

            self.assertNotEqual(rc, 0)
            summary = json.loads((fx["out"] / "summary.json").read_text(encoding="utf-8"))
            self.assertFalse(summary["valid"])
            self.assertNotEqual(summary["verdict"], "STAGE1_INTEGRATION_QUALIFIED")

    def test_49_workflow_v54_three_stage_contract_and_no_redundant_suites(self) -> None:
        """Verify 3-stage hardware workflow contract, binary digest pinning, and no redundant historical suites."""
        wf = SCRIPT_DIR.parent / ".github" / "workflows" / "frontier-vii-c9398b3f-coding-agent-v3.yml"
        content = wf.read_text(encoding="utf-8")
        for required_tok in (
            "instrumented_bin_url:",
            "16bb54ed51685c78b1a4cbf533c3365a34068e70e8d8b7b05c21fd8b1bcca803",
            "f5f5954c45a46c21f769f616594cad1250677a89",
            "--stage1-qualification",
            "--expensive-retain-work-disk",
            "--pairs 15",
            "--competitive",
            "--diagnostic-mode",
            "--diagnostic-memory-stat-interval-ms 25",
            "stage1-integration",
            "stage2-primary",
            "stage3-diagnostics",
        ):
            self.assertIn(required_tok, content, f"workflow missing {required_tok!r}")
        # Do not rerun redundant historical Frontier suites in the hardware workflow
        self.assertNotIn("frontier/test_frontier.py", content)
        self.assertNotIn("frontier7/test_frontier7.py", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
