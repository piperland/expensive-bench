#!/usr/bin/env python3
import copy
import importlib.util
import json
import os
import math
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import frontier14_1_cgroup_runner as runner
import cgroup_preflight
import runtime

CONTRACT_PATH = Path(__file__).parent / "benchmark-integration-contract.json"


def make_valid_receipt():
    return {
        "trial_id": "primary_01_expensive_xiv_1_gnu",
        "arm": "expensive_xiv_1_gnu",
        "status": "completed",
        "exit_code": 0,
        "cleanup_verified": True,
        "binary_binding_verified": True,
        "retained_disk_verified": True,
        "phase_durations_ms": {
            "provision_to_ready_ms": 100.0,
            "extract_ms": 50.0,
            "compile_and_initial_test_ms": 500.0,
            "edit_recompile_and_verify_ms": 300.0,
            "simulated_model_idle_ms": 0.0,
            "snapshot_create_ms": 118.4,
            "restore_ms": 12.1,
            "restore_to_first_cmd_ms": 100.0,
            "followup_verify_ms": 200.0,
            "destroy_ms": 95.5,
        },
        "cgroup_v2": {
            "hierarchy_verified": True,
            "complete_lifecycle_economics_qualified": False,
            "scope_disclosure": "Producer hierarchy is measured; outer clone, host verification and cgroup teardown remain outside.",
            "trial_root": {
                "cpu_usage_usec": 1120000,
                "cpu_user_usec": 640000,
                "cpu_system_usec": 480000,
                "memory_peak_bytes": 540000000,
                "memory_residency_mib_s": 1420.5,
                "memory_sample_coverage_ratio": 0.985,
                "memory_sampling_overhead_ms": 14.2,
                "io_read_bytes": 18000000,
                "io_write_bytes": 460000000,
                "wall_duration_ms": 3650.0,
            },
            "nested_producer": {
                "producer_cpu_usage_usec": 1065000,
                "producer_cpu_user_usec": 610000,
                "producer_cpu_system_usec": 455000,
                "producer_memory_peak_bytes": 532000000,
                "producer_memory_residency_mib_s": 1390.0,
                "producer_io_read_bytes": 16000000,
                "producer_io_write_bytes": 458000000,
                "producer_pid_placement_verified": True,
                "producer_escaped_pids": 0,
            },
            "sampling_diagnostics": {
                "sample_count": 147,
                "root_sample_count": 147,
                "producer_sample_count": 147,
                "memory_sample_window_ms": 3650.0,
                "observer_wall_duration_ms": 3700.0,
                "sampling_overhead_ms": 14.2,
                "sampling_overhead_ratio": 14.2 / 3700.0,
                "root_memory_sample_coverage_ratio": 0.985,
                "producer_memory_sample_coverage_ratio": 0.982,
                "max_sampling_overhead_ratio": 0.05,
                "min_memory_sample_coverage_ratio": 0.90,
                "overhead_components_ms": {
                                    "cgroup_reads": 5.0,
                                    "process_containment_checks": 9.2,
                                    "sampling_control_and_bookkeeping": 0.0,
                                },
                "failure_reasons": [],
                "valid": True,
            },
        },
    }


class Frontier141ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = json.loads(CONTRACT_PATH.read_text())

    def test_01_campaign_contract_invariants(self):
        self.assertEqual(runner.validate_campaign_contract(self.contract), [])
        self.assertEqual(
            self.contract["benchmark_repo"]["starting_parent_commit"],
            "fa86ef064b1a363b24f320ef0145aaede8a02d26",
        )
        self.assertEqual(
            self.contract["preserved_identities"]["firecracker_version"],
            "v1.18.0",
        )
        self.assertEqual(
            self.contract["preserved_identities"]["frontier_xiii_1_gnu_coding_agent_eval_sha256"],
            "e1c15097bb470731621f1fe950b148db17d9fb56ccc62c4de147d8cecf488ac6",
        )

    def test_02_valid_trial_receipt_qualifies(self):
        res = runner.validate_trial_receipt(make_valid_receipt(), self.contract)
        self.assertTrue(res.qualified, res.errors)
        self.assertFalse(res.complete_economics_qualified)
        self.assertEqual(
            res.summary["complete_lifecycle_economics"],
            "NOT_QUALIFIED_OUTER_SCOPES_UNMEASURED",
        )
        self.assertIn("sampling_overhead_ratio", res.summary)
        self.assertIn("observer_wall_duration_ms", res.summary)
        self.assertIn("sampling_sample_count", res.summary)
        self.assertIn("producer_coverage_ratio", res.summary)

    def test_03_missing_cgroup_never_qualifies(self):
        r = make_valid_receipt()
        del r["cgroup_v2"]
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.qualified)
        self.assertFalse(res.complete_economics_qualified)
        self.assertIn("cgroup_v2_missing", res.errors)

    def test_04_missing_nested_metric_never_qualifies(self):
        r = make_valid_receipt()
        del r["cgroup_v2"]["nested_producer"]["producer_cpu_usage_usec"]
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.complete_economics_qualified)
        self.assertIn("invalid_producer_metric:producer_cpu_usage_usec", res.errors)

    def test_05_non_finite_and_negative_values_rejected(self):
        for bad in (float("nan"), float("inf"), float("-inf"), -1.0, None, True, "123"):
            r = make_valid_receipt()
            r["cgroup_v2"]["trial_root"]["memory_residency_mib_s"] = bad
            res = runner.validate_trial_receipt(r, self.contract)
            self.assertFalse(res.complete_economics_qualified, f"bad={bad}")

    def test_06_escaped_producer_pid_rejected(self):
        r = make_valid_receipt()
        r["cgroup_v2"]["nested_producer"]["producer_escaped_pids"] = 1
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.complete_economics_qualified)
        self.assertTrue(any("producer_escaped_pids" in e for e in res.errors))

    def test_07_unverified_pid_placement_rejected(self):
        r = make_valid_receipt()
        r["cgroup_v2"]["nested_producer"]["producer_pid_placement_verified"] = False
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.complete_economics_qualified)
        self.assertIn("producer_pid_placement_not_verified", res.errors)

    def test_08_producer_cpu_exceeding_trial_root_rejected(self):
        r = make_valid_receipt()
        del r["cgroup_v2"]["complete_lifecycle_economics_qualified"]
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.qualified)
        self.assertIn("complete_lifecycle_economics_must_remain_unqualified", res.errors)

        r = make_valid_receipt()
        r["cgroup_v2"]["nested_producer"]["producer_cpu_usage_usec"] = 1200000
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.complete_economics_qualified)
        self.assertIn("producer_cpu_exceeds_trial_root_cpu", res.errors)

    def test_09_phase_sum_exceeding_wall_rejected(self):
        r = make_valid_receipt()
        r["phase_durations_ms"]["edit_recompile_and_verify_ms"] = 5000.0
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.complete_economics_qualified)
        self.assertIn("phase_sum_exceeds_wall_duration", res.errors)

    def test_10_low_coverage_or_high_sampling_overhead_rejected(self):
        r1 = make_valid_receipt()
        r1["cgroup_v2"]["trial_root"]["memory_sample_coverage_ratio"] = 0.72
        self.assertFalse(runner.validate_trial_receipt(r1, self.contract).complete_economics_qualified)

        r2 = make_valid_receipt()
        r2["cgroup_v2"]["trial_root"]["memory_sampling_overhead_ms"] = 400.0
        r2["cgroup_v2"]["sampling_diagnostics"]["sampling_overhead_ms"] = 400.0
        r2["cgroup_v2"]["sampling_diagnostics"]["sampling_overhead_ratio"] = 400.0 / 3700.0
        self.assertFalse(runner.validate_trial_receipt(r2, self.contract).complete_economics_qualified)

    def test_11_non_terminal_or_failed_cleanup_rejected(self):
        r = make_valid_receipt()
        r["status"] = "timeout"
        r["cleanup_verified"] = False
        res = runner.validate_trial_receipt(r, self.contract)
        self.assertFalse(res.qualified)
        self.assertIn("non_terminal_status:timeout", res.errors)
        self.assertIn("cleanup_not_verified", res.errors)

    def test_12_cgroup_stat_parsers_and_residency_integrator(self):
        cpu = runtime.parse_cpu_stat("usage_usec 1000000\nuser_usec 600000\nsystem_usec 400000\n")
        self.assertEqual(cpu["usage_usec"], 1000000)
        rbytes, wbytes = runtime.parse_io_stat("8:0 rbytes=1024 wbytes=4096 rios=1 wios=2\n259:0 rbytes=512 wbytes=512\n")
        self.assertEqual((rbytes, wbytes), (1536, 4608))
        with self.assertRaises(ValueError):
            runtime.parse_io_stat("8:0 rios=1 wios=2\n")
        with self.assertRaises(ValueError):
            runtime.parse_io_stat("8:0 rbytes=1 rios=1\n")
        mib = 1024 * 1024
        residency, cov = runtime.integrate_residency(
            [(0.0, 100 * mib), (1.0, 200 * mib), (2.0, 200 * mib)],
            start=0.0,
            end=2.0,
            max_gap_s=1.1,
        )
        self.assertAlmostEqual(residency, 350.0, places=6)
        self.assertAlmostEqual(cov, 1.0, places=6)
        _, gap_cov = runtime.integrate_residency(
            [(0.0, 100 * mib), (0.5, 100 * mib), (2.0, 200 * mib)],
            start=0.0,
            end=2.0,
            max_gap_s=0.6,
        )
        self.assertLess(gap_cov, 0.90)

    def test_13_binary_binding_and_retained_disk_verification(self):
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "coding_agent_eval"
            bin_path.write_bytes(b"fake-elf-payload")
            good_sha = runner.sha256_file(bin_path)
            self.assertTrue(runner.verify_binary_binding(bin_path, good_sha)["ok"])
            self.assertFalse(runner.verify_binary_binding(bin_path, "0" * 64)["ok"])

            disk_path = Path(td) / "retained.ext4"
            disk_path.write_bytes(b"\x00" * 70000 + b"EXPENSIVE_DISK_COMMIT_OK" + b"\x00" * 5000)
            disk_sha = runner.sha256_file(disk_path)
            ok = runner.verify_retained_disk_artifact(disk_path, disk_sha, b"EXPENSIVE_DISK_COMMIT_OK")
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["bytes_scanned"], disk_path.stat().st_size)
            bad = runner.verify_retained_disk_artifact(disk_path, disk_sha, b"MISSING_MARKER")
            self.assertFalse(bad["ok"])

    def test_14_hierarchical_runtime_fail_closed_and_cli_reconciliation(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for path in (root, producer):
                (path / "memory.current").write_text("4096\n", encoding="ascii")
                (path / "memory.peak").write_text("8192\n", encoding="ascii")
                (path / "cpu.stat").write_text(
                    "usage_usec 100\nuser_usec 60\nsystem_usec 40\n", encoding="ascii"
                )
                (path / "io.stat").write_text("8:0 rbytes=10 wbytes=20\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base), patch.object(
                runtime, "_proc_processes", return_value={101: (100, 101, "S")}
            ), patch.object(runtime, "_proc_cgroup_path", return_value="/trial/producer"):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=20)
                sampler.set_process_group(101)
                sampler.start()
                time.sleep(0.2)
                receipt = sampler.stop()
            diagnostics = receipt["sampling_diagnostics"]
            self.assertGreaterEqual(diagnostics["sample_count"], 2)
            self.assertGreater(diagnostics["observer_wall_duration_ms"], 0)
            self.assertGreaterEqual(diagnostics["sampling_overhead_ms"], 0)
            self.assertIsNotNone(diagnostics["root_memory_sample_coverage_ratio"])
            self.assertIsNotNone(diagnostics["producer_memory_sample_coverage_ratio"])
            self.assertIn("overhead_components_ms", diagnostics)
            self.assertIn("sampling_control_and_bookkeeping", diagnostics["overhead_components_ms"])
            self.assertAlmostEqual(
                diagnostics["sampling_overhead_ms"],
                sum(diagnostics["overhead_components_ms"].values()),
                delta=0.05,
            )
            # This short deterministic integration path records sampling cost but
            # does not claim empirical performance qualification.
            self.assertEqual(
                cgroup_preflight.COHORTS[0]["performance_gate"], False
            )

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for path in (root, producer):
                (path / "memory.current").write_text("4096\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base), patch.object(
                runtime, "_proc_processes", return_value={101: (100, 101, "S")}
            ), patch.object(runtime, "_proc_cgroup_path", return_value="/outside"):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=5)
                sampler.set_process_group(101)
                with self.assertRaises(RuntimeError):
                    sampler.start()
                self.assertIn(101, sampler.escaped_pids)

        with self.assertRaises(ValueError):
            runtime.integrate_residency(
                [(0.0, 1), (0.1, 1), (0.05, 1)], 0.0, 0.05, 0.02
            )
        rec = self.contract["cli_test_reconciliation"]
        self.assertEqual(rec["frontier_xiv_reported"], 14)
        self.assertEqual(rec["frontier_xiv_1_actual_without_skip"], 17)
        self.assertEqual(len(rec["three_previously_skipped_non_kvm_cli_tests"]), 3)
        repo_root = Path(__file__).resolve().parents[1]
        runner_path = repo_root / "frontier13-calc-repo" / "runner.py"
        sys.path.insert(0, str(runner_path.parent))
        if os.name == "posix":
            spec = importlib.util.spec_from_file_location("frontier13_runner_test", runner_path)
            self.assertIsNotNone(spec)
            self.assertIsNotNone(spec.loader)
            production_runner = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(production_runner)
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                trial_root = base / "trial"
                producer = trial_root / "producer"
                producer.mkdir(parents=True)
                (producer / "cgroup.procs").write_text("", encoding="ascii")
                for path in (trial_root, producer):
                    (path / "memory.current").write_text("4096\n", encoding="ascii")
                    (path / "memory.peak").write_text("8192\n", encoding="ascii")
                    (path / "cpu.stat").write_text(
                        "usage_usec 100\nuser_usec 60\nsystem_usec 40\n", encoding="ascii"
                    )
                    (path / "io.stat").write_text("8:0 rbytes=10 wbytes=20\n", encoding="ascii")
                with patch.object(runtime, "CGROUP_ROOT", base), patch.object(
                    runtime, "_proc_cgroup_path", return_value="/trial/producer"
                ), patch.object(
                    production_runner,
                    "_place_pid_in_cgroup",
                    return_value={"placed": True, "method": "controlled_test_double", "placement_elapsed_ms": 0.1},
                ):
                    sampler = runtime.HierarchySampler(trial_root, producer, interval_ms=20)
                    result = production_runner._run_in_cgroup(
                        [sys.executable, "-c", "import time; time.sleep(0.15); print('runner-path-ok')"],
                        os.environ.copy(), producer, 3, hierarchy_sampler=sampler,
                    )
                    rc, timed_out, stdout, stderr, _, cleanup, placement = result
                    self.assertEqual(rc, 0, stderr)
                    self.assertFalse(timed_out)
                    self.assertIn("runner-path-ok", stdout)
                    self.assertTrue(placement["placed"])
                    self.assertTrue(cleanup["cleanup_confirmed"])
                    sampler_receipt = cleanup["hierarchical_sampler_receipt"]
                    diagnostics = sampler_receipt["sampling_diagnostics"]
                    self.assertGreaterEqual(diagnostics["sample_count"], 2)
                    self.assertGreater(diagnostics["observer_wall_duration_ms"], 0)
                    self.assertGreaterEqual(diagnostics["sampling_overhead_ms"], 0)
                    self.assertIsNotNone(diagnostics["root_memory_sample_coverage_ratio"])
                    self.assertIsNotNone(diagnostics["producer_memory_sample_coverage_ratio"])
                    self.assertIn("overhead_components_ms", diagnostics)
                    producer_counters = production_runner.read_cgroup_v2_counters(
                        producer,
                        {"verified": True, "child_controllers": ["cpu", "memory", "io"]},
                    )
                    self.assertTrue(producer_counters["accounting_complete"], producer_counters)

        command = [
            sys.executable,
            str(repo_root / "frontier13-calc-repo" / "runner.py"),
            "--inputs", str(repo_root / "missing-inputs"),
            "--assets", str(repo_root / "missing-assets"),
            "--fixture-evidence", str(repo_root / "missing-fixture"),
            "--out", str(repo_root / "unused-output"),
            "--three-arm", "--qualification-stage", "stage1", "--pairs", "1", "--competitive",
            "--original-expensive-bin", str(repo_root / "missing-original"),
            "--optimized-expensive-bin", str(repo_root / "missing-optimized"),
            "--expensive-retain-work-disk",
        ]
        cli = subprocess.run(command, cwd=repo_root, text=True, capture_output=True, check=False)
        self.assertNotEqual(cli.returncode, 0)
        self.assertIn("require --frontier-xiv1-cgroup", cli.stderr)

    def test_15_sampling_gate_exact_boundaries_are_deterministic(self):
        exact = runtime.validate_sampling_bounds(50.0, 1000.0, 0.90, 0.90)
        self.assertTrue(exact["valid"], exact)
        self.assertEqual(exact["sampling_overhead_ratio"], 0.05)
        overhead_fail = runtime.validate_sampling_bounds(50.001, 1000.0, 0.95, 0.95)
        self.assertFalse(overhead_fail["valid"])
        self.assertIn("sampling_overhead_exceeds_5_percent", overhead_fail["failure_reasons"])
        coverage_fail = runtime.validate_sampling_bounds(10.0, 1000.0, 0.90, 0.899)
        self.assertFalse(coverage_fail["valid"])
        self.assertIn("producer_memory_coverage_below_90_percent", coverage_fail["failure_reasons"])

        # Exercise the actual deterministic fixed-work child command. Its output
        # proves completion and work identity; this check makes no timing claim.
        command = cgroup_preflight._command(64)
        self.assertNotIn("sleep", " ".join(command).lower())
        completed = subprocess.run(command, text=True, capture_output=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        marker = "frontier-xiv1-fixed-work:"
        line = next((item for item in completed.stdout.splitlines() if item.startswith(marker)), None)
        self.assertIsNotNone(line, completed.stdout)
        payload = json.loads(line[len(marker):])
        self.assertEqual(payload["work_units"], 64)
        self.assertRegex(payload["sha256"], r"^[0-9a-f]{64}$")

        short = cgroup_preflight.COHORTS[0]
        self.assertFalse(short["performance_gate"])
        self.assertEqual(short["minimum_observer_wall_ms"], 0)
        for cohort in cgroup_preflight.COHORTS[1:]:
            self.assertTrue(cohort["performance_gate"])
            self.assertGreater(cohort["minimum_observer_wall_ms"], 0)

    def test_16_failed_sampling_receipt_retains_measurements_and_reasons(self):
        samples = [(index * 0.05, 4096) for index in range(21)]
        receipt = {
            "trial_start_monotonic_s": 0.0,
            "trial_end_monotonic_s": 1.0,
            "observer_start_monotonic_s": 0.0,
            "observer_end_monotonic_s": 1.0,
            "root_samples": samples,
            "producer_samples": samples,
            "sample_count": len(samples),
            "sampling_overhead_ms": 60.0,
            "overhead_components_ms": {
                            "cgroup_reads": 20.0,
                            "process_containment_checks": 40.0,
                            "sampling_control_and_bookkeeping": 0.0,
                        },
            "observed_pids": [101],
            "placement_observations": 21,
            "escaped_pids": [],
            "errors": [],
        }
        diagnostics = runtime.sampling_diagnostics(receipt, interval_ms=50)
        self.assertFalse(diagnostics["valid"])
        self.assertEqual(diagnostics["sample_count"], 21)
        self.assertEqual(diagnostics["observer_wall_duration_ms"], 1000.0)
        self.assertEqual(diagnostics["sampling_overhead_ms"], 60.0)
        self.assertEqual(
            sum(diagnostics["overhead_components_ms"].values()),
            diagnostics["sampling_overhead_ms"],
        )
        self.assertEqual(diagnostics["root_memory_sample_coverage_ratio"], 1.0)
        self.assertEqual(diagnostics["producer_memory_sample_coverage_ratio"], 1.0)
        self.assertIn("sampling_overhead_exceeds_5_percent", diagnostics["failure_reasons"])



    def test_17_native_and_python_reference_parity_on_complex_proc_tree(self):
        """Deterministic parity across Python reference, native full-scan, and native session-cached modes."""
        native = runtime.load_native_observer()
        self.assertIsNotNone(native, f"native observer failed to compile: {runtime._NATIVE_BUILD_ERROR}")

        def build_proc(proc_dir: Path) -> None:
            proc_dir.mkdir()
            entries = [
                # Unrelated system processes in other sessions (sid != 5000)
                (1, "(systemd)", "S", 0, 1, 1, "/init.scope"),
                (2, "(kthreadd)", "S", 0, 0, 0, "/"),
                (42, "(svc (nested) name)", "S", 1, 42, 42, "/system.slice/svc.service"),
                (77, "(reusable-unrelated)", "S", 1, 77, 77, "/system.slice/old.service"),
                # Target tree: root=5000 (sid=5000, pgid=5000)
                (5000, "(coding_agent (v1))", "S", 100, 5000, 5000, "/trial/producer"),
                (5001, "(child worker)", "R", 5000, 5000, 5000, "/trial/producer"),
                (5002, "(grandchild)", "S", 5001, 5000, 5000, "/trial/producer/nested"),
                # Reparented to PID 1, still in pgid 5000
                (5003, "(reparented)", "S", 1, 5000, 5000, "/trial/producer"),
                # Zombie & dead descendants must be ignored
                (5004, "(zombie)", "Z", 5000, 5000, 5000, "/outside"),
                (5005, "(dead)", "X", 5000, 5000, 5000, "/outside"),
                # Descendant that called setsid() and escaped cgroup
                (5006, "(escaped-child)", "S", 5001, 5006, 5006, "/outside/escaped"),
            ]
            for pid, comm, st, ppid, pgid, sid, cg in entries:
                d = proc_dir / str(pid)
                d.mkdir()
                (d / "stat").write_text(f"{pid} {comm} {st} {ppid} {pgid} {sid} 0 -1 0\n", encoding="ascii")
                (d / "cgroup").write_text(f"0::{cg}\n", encoding="ascii")

        def run_mode(use_native: bool, cache_mode: int):
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                root = base / "trial"
                producer = root / "producer"
                producer.mkdir(parents=True)
                for p in (root, producer):
                    (p / "memory.current").write_text("4096\n", encoding="ascii")
                proc_dir = base / "proc"
                build_proc(proc_dir)

                with patch.object(runtime, "CGROUP_ROOT", base):
                    sampler = runtime.HierarchySampler(
                        root,
                        producer,
                        interval_ms=25,
                        proc_root=proc_dir,
                        use_native=use_native,
                        session_cache_mode=cache_mode,
                    )
                    sampler.set_process_group(5000)
                    # Sample 1: populates cache in session_cache_mode=2
                    sampler._check_processes()
                    s1 = (sorted(sampler.observed_pids), sorted(sampler.escaped_pids), sampler.placement_observations, list(sampler.errors))

                    # Sample 2: simulate PID 77 exiting and being recycled with a fresh directory inode as an escaped child of 5000!
                    old77 = proc_dir / "77"
                    (old77 / "stat").unlink()
                    (old77 / "cgroup").unlink()
                    old77.rmdir()
                    # Create a spacer directory so tmpfs/ext4 allocates a distinct inode before recreating 77
                    (base / "inode_spacer").mkdir()
                    new77 = proc_dir / "77"
                    new77.mkdir()
                    (new77 / "stat").write_text("77 (recycled-child) S 5000 5000 5000 0 -1 0\n", encoding="ascii")
                    (new77 / "cgroup").write_text("0::/outside/recycled\n", encoding="ascii")

                    sampler._check_processes()
                    s2 = (sorted(sampler.observed_pids), sorted(sampler.escaped_pids), sampler.placement_observations, list(sampler.errors))
                    stats = dict(sampler.observer_stats)
                    sampler._release_resources()
                    return s1, s2, stats

        py_s1, py_s2, _ = run_mode(use_native=False, cache_mode=0)
        c_full_s1, c_full_s2, _ = run_mode(use_native=True, cache_mode=0)
        c_cached_s1, c_cached_s2, c_cached_stats = run_mode(use_native=True, cache_mode=2)

        self.assertEqual(py_s1, ([5000, 5001, 5002, 5003, 5006], [5006], 4, []))
        self.assertEqual(c_full_s1, py_s1)
        self.assertEqual(c_cached_s1, py_s1)

        # Sample 2 must detect recycled PID 77 as both observed and escaped in ALL three modes!
        self.assertEqual(py_s2, ([77, 5000, 5001, 5002, 5003, 5006], [77, 5006], 8, []))
        self.assertEqual(c_full_s2, py_s2)
        self.assertEqual(c_cached_s2, py_s2)
        # Verify cache actually hit on the 3 unchanged unrelated PIDs (1, 2, 42) in sample 2
        self.assertEqual(c_cached_stats["cache_hits"], 3)

    def test_18_native_observer_negative_fail_closed_regressions(self):
        """Malformed /proc/<pid>/stat, missing 0:: cgroup line, and mid-run escapes must fail closed."""
        # 1. Malformed stat
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            proc_dir = base / "proc"
            (proc_dir / "101").mkdir(parents=True)
            (proc_dir / "101" / "stat").write_text("101 (broken_no_rparen S 1 101 101\n", encoding="ascii")
            (proc_dir / "101" / "cgroup").write_text("0::/trial/producer\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True)
                sampler.set_process_group(101)
                with self.assertRaises(RuntimeError):
                    sampler.start()
                self.assertTrue(any("malformed /proc/101/stat" in e for e in sampler.errors), sampler.errors)

        # 2. Missing 0:: unified cgroup line
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            proc_dir = base / "proc"
            (proc_dir / "101").mkdir(parents=True)
            (proc_dir / "101" / "stat").write_text("101 (ok) S 1 101 101 0\n", encoding="ascii")
            (proc_dir / "101" / "cgroup").write_text("1:name=systemd:/trial/producer\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True)
                sampler.set_process_group(101)
                with self.assertRaises(RuntimeError):
                    sampler.start()
                self.assertTrue(any("no unified cgroup membership" in e for e in sampler.errors), sampler.errors)

        # 3. Mid-run escape after clean start
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            proc_dir = base / "proc"
            (proc_dir / "101").mkdir(parents=True)
            (proc_dir / "101" / "stat").write_text("101 (ok) S 1 101 101 0\n", encoding="ascii")
            (proc_dir / "101" / "cgroup").write_text("0::/trial/producer\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True, session_cache_mode=2)
                sampler.set_process_group(101)
                sampler.start()
                time.sleep(0.03)
                # Spawn a child outside the cgroup mid-run
                (proc_dir / "102").mkdir()
                (proc_dir / "102" / "stat").write_text("102 (escaped) S 101 101 101 0\n", encoding="ascii")
                (proc_dir / "102" / "cgroup").write_text("0::/outside\n", encoding="ascii")
                time.sleep(0.04)
                receipt = sampler.stop()
                self.assertIn(102, receipt["escaped_pids"])
                self.assertFalse(receipt["sampling_diagnostics"]["valid"])
                self.assertIn("producer_process_escaped_cgroup", receipt["sampling_diagnostics"]["failure_reasons"])

    def test_19_native_observer_live_proc_parity_and_no_fd_leak(self):
        """Verify live Linux /proc parity against Python reference and zero open FD leaks."""
        if os.name != "posix" or not Path("/proc/self/cgroup").is_file():
            self.skipTest("Linux /proc required")
        self_cg = runtime._proc_cgroup_path(os.getpid())
        self.assertIsNotNone(self_cg)
        fd_before = len(os.listdir("/proc/self/fd"))
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            rel = self_cg.lstrip("/") or "root"
            producer = base / rel
            root = producer.parent if producer.parent != base else base
            producer.mkdir(parents=True, exist_ok=True)
            for p in (root, producer):
                (p / "memory.current").write_text("8192\n", encoding="ascii")
            child = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(0.15)"],
                start_new_session=True,
            )
            try:
                with patch.object(runtime, "CGROUP_ROOT", base):
                    py_s = runtime.HierarchySampler(root, producer, interval_ms=25, use_native=False)
                    py_s.set_process_group(child.pid)
                    py_s._check_processes()

                    c_s = runtime.HierarchySampler(root, producer, interval_ms=25, use_native=True, session_cache_mode=1)
                    c_s.set_process_group(child.pid)
                    c_s.start()
                    time.sleep(0.08)
                    receipt = c_s.stop()
                    py_s._release_resources()

                self.assertEqual(sorted(py_s.observed_pids), receipt["observed_pids"])
                self.assertEqual(sorted(py_s.escaped_pids), receipt["escaped_pids"])
                self.assertEqual(receipt["observer_backend"], "native_c_session_cached")
                self.assertGreaterEqual(receipt["observer_stats"]["cache_hits"], 1)
            finally:
                child.wait(timeout=5)
        fd_after = len(os.listdir("/proc/self/fd"))
        self.assertEqual(fd_before, fd_after, f"FD leak detected: before={fd_before}, after={fd_after}")



    def test_20_enumeration_and_native_read_failures_fail_closed(self):
        """Finding 1: proc directory enumeration and read/truncation failures always fail closed."""
        # 1. Missing/unopenable proc_root fails closed (never succeeds)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            missing_proc = base / "does_not_exist"
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=missing_proc, use_native=True)
                sampler.set_process_group(101)
                with self.assertRaises(RuntimeError):
                    sampler.start()
                self.assertTrue(any("process_containment_check:OSError" in e for e in sampler.errors), sampler.errors)

        # 2. Truncated /proc/<pid>/cgroup (> 16 KiB) fails closed
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            proc_dir = base / "proc"
            (proc_dir / "101").mkdir(parents=True)
            (proc_dir / "101" / "stat").write_text("101 (ok) S 1 101 101 0\n", encoding="ascii")
            (proc_dir / "101" / "cgroup").write_text("0::/" + ("a" * 20000) + "\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True)
                sampler.set_process_group(101)
                with self.assertRaises(RuntimeError):
                    sampler.start()
                self.assertTrue(any("truncated procfs read" in e for e in sampler.errors), sampler.errors)

        # 3. Unreadable /proc/<pid>/stat (non-root EACCES) fails closed when uid != 0
        if os.name == "posix" and os.getuid() != 0:
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                root = base / "trial"
                producer = root / "producer"
                producer.mkdir(parents=True)
                for p in (root, producer):
                    (p / "memory.current").write_text("4096\n", encoding="ascii")
                proc_dir = base / "proc"
                (proc_dir / "101").mkdir(parents=True)
                stat_file = proc_dir / "101" / "stat"
                stat_file.write_text("101 (ok) S 1 101 101 0\n", encoding="ascii")
                (proc_dir / "101" / "cgroup").write_text("0::/trial/producer\n", encoding="ascii")
                os.chmod(stat_file, 0o000)
                try:
                    with patch.object(runtime, "CGROUP_ROOT", base):
                        sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True)
                        sampler.set_process_group(101)
                        with self.assertRaises(RuntimeError):
                            sampler.start()
                        self.assertTrue(any("failed reading /proc/101/stat" in e for e in sampler.errors), sampler.errors)
                finally:
                    os.chmod(stat_file, 0o600)

        # 4. Empty or truncated memory.current fails closed
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            (root / "memory.current").write_text("", encoding="ascii")
            (producer / "memory.current").write_text("4096\n", encoding="ascii")
            with self.assertRaises(ValueError):
                runtime._read_current(root)
            (root / "memory.current").write_text("9" * 80 + "\n", encoding="ascii")
            with self.assertRaises(OSError):
                runtime._read_current(root)

    def test_21_compiled_helper_provenance_and_binary_verification(self):
        """Finding 2: compiled helper lives in private 0700 dir, passes binary identity verification, and records provenance."""
        prov = runtime.native_observer_provenance()
        self.assertTrue(prov["native_available"], prov)
        self.assertTrue(prov["binary_verified"], prov)
        self.assertEqual(prov["private_build_dir_mode"], "0700")
        self.assertRegex(prov["source_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(prov["binary_sha256"], r"^[0-9a-f]{64}$")
        self.assertIsNotNone(prov["compiler_path"])

        # Negative binary verification checks: non-0700 dir, symlink, and group/world-writable file
        uid = os.getuid()
        with tempfile.TemporaryDirectory() as td:
            bad_dir = Path(td) / "world_readable"
            bad_dir.mkdir()
            os.chmod(bad_dir, 0o755)
            f = bad_dir / "helper.so"
            f.write_bytes(b"ELF")
            os.chmod(f, 0o500)
            with self.assertRaises(PermissionError):
                runtime._verify_compiled_binary(bad_dir, f, uid)

            good_dir = Path(td) / "private_dir"
            good_dir.mkdir()
            os.chmod(good_dir, 0o700)
            target = good_dir / "real.so"
            target.write_bytes(b"ELF")
            os.chmod(target, 0o500)
            sym = good_dir / "link.so"
            sym.symlink_to(target)
            with self.assertRaises(OSError):
                runtime._verify_compiled_binary(good_dir, sym, uid)

            writable = good_dir / "writable.so"
            writable.write_bytes(b"ELF")
            os.chmod(writable, 0o777)
            with self.assertRaises(PermissionError):
                runtime._verify_compiled_binary(good_dir, writable, uid)

            digest = runtime._verify_compiled_binary(good_dir, target, uid)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

        # Verify provenance propagates through stop() -> sampling_diagnostics() -> collect_hierarchical_accounting()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
                (p / "memory.peak").write_text("8192\n", encoding="ascii")
                (p / "cpu.stat").write_text("usage_usec 100\nuser_usec 60\nsystem_usec 40\n", encoding="ascii")
                (p / "io.stat").write_text("8:0 rbytes=10 wbytes=20\n", encoding="ascii")
            proc_dir = base / "proc"
            (proc_dir / "5000").mkdir(parents=True)
            (proc_dir / "5000" / "stat").write_text("5000 (agent) S 1 5000 5000 0\n", encoding="ascii")
            (proc_dir / "5000" / "cgroup").write_text("0::/trial/producer\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True, session_cache_mode=2)
                sampler.set_process_group(5000)
                sampler.start()
                time.sleep(0.06)
                receipt = sampler.stop()
            self.assertIn("observer_provenance", receipt)
            self.assertTrue(receipt["observer_provenance"]["binary_verified"])
            self.assertEqual(receipt["observer_provenance"]["binary_sha256"], prov["binary_sha256"])
            self.assertIn("observer_provenance", receipt["sampling_diagnostics"])
            wall_ms = (receipt["trial_end_monotonic_s"] - receipt["trial_start_monotonic_s"]) * 1000.0
            acct = runtime.collect_hierarchical_accounting(root, producer, receipt, wall_ms, interval_ms=10)
            self.assertEqual(acct["observer_provenance"]["binary_sha256"], prov["binary_sha256"])

    def test_22_cached_observer_lifecycle_transitions_and_full_scan_fallback(self):
        """Finding 3: non-session-leader root retains full scan; exited PIDs are evicted; terminal stop() runs full scan."""
        # 1. Non-session-leader root (sid=999 != root_pid=5000) MUST retain full scan (no caching)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            proc_dir = base / "proc"
            for pid, ppid, pgid, sid, cg in (
                (1, 0, 1, 1, "/init.scope"),
                (42, 1, 42, 42, "/system.slice/svc"),
                (5000, 999, 5000, 999, "/trial/producer"),
            ):
                (proc_dir / str(pid)).mkdir(parents=True)
                (proc_dir / str(pid) / "stat").write_text(f"{pid} (p) S {ppid} {pgid} {sid} 0\n", encoding="ascii")
                (proc_dir / str(pid) / "cgroup").write_text(f"0::{cg}\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True, session_cache_mode=2)
                sampler.set_process_group(5000)
                sampler._check_processes()
                sampler._check_processes()
                self.assertEqual(sampler.observer_backend, "native_c_full_scan")
                self.assertEqual(sampler.observer_stats["cache_hits"], 0)
                sampler._release_resources()

        # 2. Exited unrelated PID is evicted via mark-and-sweep, so subsequent reuse is caught even on reuse
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            proc_dir = base / "proc"
            for pid, ppid, pgid, sid, cg in (
                (1, 0, 1, 1, "/init.scope"),
                (77, 1, 77, 77, "/system.slice/old"),
                (5000, 1, 5000, 5000, "/trial/producer"),
            ):
                (proc_dir / str(pid)).mkdir(parents=True)
                (proc_dir / str(pid) / "stat").write_text(f"{pid} (p) S {ppid} {pgid} {sid} 0\n", encoding="ascii")
                (proc_dir / str(pid) / "cgroup").write_text(f"0::{cg}\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True, session_cache_mode=2)
                sampler.set_process_group(5000)
                # Step 1: caches 1 and 77
                sampler._check_processes()
                # Step 2: 77 exits -> must be evicted!
                (proc_dir / "77" / "stat").unlink()
                (proc_dir / "77" / "cgroup").unlink()
                (proc_dir / "77").rmdir()
                sampler._check_processes()
                self.assertGreaterEqual(sampler.observer_stats["cache_evictions"], 1)
                # Step 3: 77 reappears as an escaped descendant of 5000
                (proc_dir / "77").mkdir()
                (proc_dir / "77" / "stat").write_text("77 (new) S 5000 5000 5000 0\n", encoding="ascii")
                (proc_dir / "77" / "cgroup").write_text("0::/outside/reused\n", encoding="ascii")
                sampler._check_processes()
                self.assertIn(77, sampler.escaped_pids)
                sampler._release_resources()

        # 3. Terminal stop() always executes a full uncached reconciliation scan (full_scans >= 2)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "trial"
            producer = root / "producer"
            producer.mkdir(parents=True)
            for p in (root, producer):
                (p / "memory.current").write_text("4096\n", encoding="ascii")
            proc_dir = base / "proc"
            for pid, ppid, pgid, sid, cg in (
                (1, 0, 1, 1, "/init.scope"),
                (5000, 1, 5000, 5000, "/trial/producer"),
            ):
                (proc_dir / str(pid)).mkdir(parents=True)
                (proc_dir / str(pid) / "stat").write_text(f"{pid} (p) S {ppid} {pgid} {sid} 0\n", encoding="ascii")
                (proc_dir / str(pid) / "cgroup").write_text(f"0::{cg}\n", encoding="ascii")
            with patch.object(runtime, "CGROUP_ROOT", base):
                sampler = runtime.HierarchySampler(root, producer, interval_ms=10, proc_root=proc_dir, use_native=True, session_cache_mode=2)
                sampler.set_process_group(5000)
                sampler.start()
                time.sleep(0.05)
                receipt = sampler.stop()
            self.assertGreaterEqual(receipt["observer_stats"]["full_scans"], 2)

    def test_23_reproducible_benchmark_distinguishes_actual_and_synthetic(self):
        """Finding 4: reproducible benchmark source exists and separates actual Linux vs synthetic observations."""
        bench_path = Path(__file__).resolve().with_name("benchmark_observer.py")
        self.assertTrue(bench_path.is_file())
        spec = importlib.util.spec_from_file_location("benchmark_observer_test", bench_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.BASELINE_REF, "06eaa873615d72ae26ea10aacafab20cc27e2c55")
        self.assertTrue(callable(mod.run_actual_linux_cohort))
        self.assertTrue(callable(mod.run_synthetic_320pid_cohort))



    def test_24_io_stat_strict_per_device_and_legitimate_zero_distinction(self):
        """v4: distinguish legitimate zero I/O from unavailable/malformed/incomplete per-device accounting."""
        # 1. Legitimate empty io.stat allowed ONLY when io controller is verified
        parsed_zero = runtime.parse_io_stat_detailed("", io_controller_verified=True, allow_empty=True)
        self.assertEqual(parsed_zero["status"], "LEGITIMATE_ZERO_ACTIVITY")
        self.assertEqual((parsed_zero["read_bytes"], parsed_zero["write_bytes"]), (0, 0))
        self.assertEqual(parsed_zero["device_ids"], [])

        # 2. Empty io.stat without verified io controller fails closed (no silent zero substitution)
        with self.assertRaises(ValueError):
            runtime.parse_io_stat("")
        with self.assertRaises(ValueError):
            runtime.parse_io_stat_detailed("", io_controller_verified=False, allow_empty=True)

        # 3. Per-device strictness: split partial counters across devices, bare device lines, duplicates, bad values
        bad_payloads = [
            "8:0 rbytes=10\n259:0 wbytes=20\n",
            "259:13 \n",
            "8:0 rbytes=10 wbytes=20\n8:0 rbytes=30 wbytes=40\n",
            "8:0 rbytes=10 wbytes=20 rbytes=5\n",
            "8:0 rbytes=abc wbytes=20\n",
            "8:0 rbytes=10 wbytes=-1\n",
            "notadevice rbytes=10 wbytes=20\n",
            "8:a rbytes=10 wbytes=20\n",
        ]
        for bad in bad_payloads:
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                runtime.parse_io_stat(bad)
            with self.assertRaises(ValueError, msg=f"cgroup_runner expected rejection for {bad!r}"):
                runner.parse_io_stat(bad)

        # 4. Scope reader distinguishes verified empty io.stat vs missing io controller vs missing io.stat
        with tempfile.TemporaryDirectory() as td:
            scope = Path(td) / "scope"
            scope.mkdir()
            (scope / "cpu.stat").write_text("usage_usec 100\nuser_usec 60\nsystem_usec 40\n", encoding="ascii")
            (scope / "memory.peak").write_text("8192\n", encoding="ascii")
            (scope / "cgroup.controllers").write_text("cpu memory io\n", encoding="ascii")
            (scope / "io.stat").write_text("", encoding="ascii")
            metrics, snap = runtime._read_scope_detailed(scope)
            self.assertIsNotNone(metrics)
            self.assertEqual(snap["status"], "LEGITIMATE_ZERO_ACTIVITY")
            self.assertEqual(metrics["io_read_bytes"], 0)
            self.assertEqual(metrics["io_write_bytes"], 0)

            # Missing io controller in cgroup.controllers must fail closed
            (scope / "cgroup.controllers").write_text("cpu memory\n", encoding="ascii")
            metrics_no_ctrl, snap_no_ctrl = runtime._read_scope_detailed(scope)
            self.assertIsNone(metrics_no_ctrl)
            self.assertEqual(snap_no_ctrl["status"], "UNAVAILABLE_IO_CONTROLLER")
            self.assertIsNone(snap_no_ctrl["read_bytes"])

            # Missing cgroup.controllers with empty io.stat must fail closed
            (scope / "cgroup.controllers").unlink()
            metrics_unverified, snap_unverified = runtime._read_scope_detailed(scope)
            self.assertIsNone(metrics_unverified)
            self.assertEqual(snap_unverified["status"], "MALFORMED_OR_INCOMPLETE_IO_STAT")

            # Missing io.stat file must fail closed
            (scope / "cgroup.controllers").write_text("cpu memory io\n", encoding="ascii")
            (scope / "io.stat").unlink()
            metrics_missing, snap_missing = runtime._read_scope_detailed(scope)
            self.assertIsNone(metrics_missing)
            self.assertEqual(snap_missing["status"], "UNAVAILABLE_IO_STAT_MISSING")

        # 5. Downstream runner.py::read_cgroup_v2_counters must never silently substitute zero on malformed io.stat
        repo_root = Path(__file__).resolve().parents[1]
        runner_path = repo_root / "frontier13-calc-repo" / "runner.py"
        spec = importlib.util.spec_from_file_location("frontier13_runner_io_test", runner_path)
        prod_runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(prod_runner)
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td)
            (cdir / "cpu.stat").write_text("usage_usec 100\nuser_usec 60\nsystem_usec 40\n", encoding="ascii")
            (cdir / "memory.peak").write_text("8192\n", encoding="ascii")
            (cdir / "memory.events").write_text("oom 0\noom_kill 0\n", encoding="ascii")
            (cdir / "io.stat").write_text("8:0 rios=1 wios=2\n", encoding="ascii")
            res = prod_runner.read_cgroup_v2_counters(cdir, {"verified": True, "child_controllers": ["cpu", "memory", "io"]})
            self.assertFalse(res["accounting_complete"])
            self.assertIsNone(res["trial_io_read_bytes"])
            self.assertIsNone(res["trial_io_write_bytes"])
            self.assertIn("io.stat", res["missing_fields"])
            self.assertEqual(res["io_accounting_diagnostics"]["status"], "MALFORMED_OR_INCOMPLETE_IO_STAT")

    def test_25_hierarchical_io_reconciliation_and_raw_snapshot_preservation(self):
        """v4: enforce aggregate + per-device hierarchical I/O reconciliation and preserve raw snapshots on failure."""
        def _run_collect(root_io_text: str, prod_io_text: str, *, require_positive_io: bool = False):
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                root = base / "trial"
                producer = root / "producer"
                producer.mkdir(parents=True)
                for p, io_txt in ((root, root_io_text), (producer, prod_io_text)):
                    (p / "cgroup.controllers").write_text("cpu memory io\n", encoding="ascii")
                    (p / "cpu.stat").write_text("usage_usec 200\nuser_usec 120\nsystem_usec 80\n", encoding="ascii")
                    (p / "memory.peak").write_text("16384\n", encoding="ascii")
                    (p / "io.stat").write_text(io_txt, encoding="ascii")
                samples = [(0.0, 4096), (0.5, 4096), (1.0, 4096)]
                receipt = {
                    "trial_start_monotonic_s": 0.0,
                    "trial_end_monotonic_s": 1.0,
                    "observer_start_monotonic_s": 0.0,
                    "observer_end_monotonic_s": 1.0,
                    "root_samples": samples,
                    "producer_samples": samples,
                    "sampling_overhead_ms": 5.0,
                    "observed_pids": [101],
                    "placement_observations": 3,
                    "escaped_pids": [],
                    "errors": [],
                }
                return runtime.collect_hierarchical_accounting(
                    root, producer, receipt, 1000.0, interval_ms=500, require_positive_io=require_positive_io
                )

        # Aggregate pass
        ok = _run_collect("8:0 rbytes=200 wbytes=400\n", "8:0 rbytes=150 wbytes=400\n", require_positive_io=True)
        self.assertTrue(ok["io_accounting"]["reconciled"])
        self.assertEqual(ok["io_accounting"]["trial_root"]["device_ids"], ["8:0"])
        self.assertEqual(ok["io_accounting"]["nested_producer"]["raw_io_stat"], "8:0 rbytes=150 wbytes=400\n")

        # Per-device violation even though aggregate producer (150) <= root (200)
        with self.assertRaises(runtime.SamplingAccountingError) as ctx:
            _run_collect(
                "8:0 rbytes=100 wbytes=100\n259:0 rbytes=100 wbytes=100\n",
                "8:0 rbytes=150 wbytes=50\n259:0 rbytes=0 wbytes=0\n",
            )
        io_diag = ctx.exception.diagnostics["io_accounting"]
        self.assertFalse(io_diag["reconciled"])
        self.assertTrue(any("producer_device_io_read_exceeds_trial_root:8:0" in r for r in io_diag["failure_reasons"]))
        self.assertIn("8:0 rbytes=100", io_diag["trial_root"]["raw_io_stat"])
        self.assertIn("8:0 rbytes=150", io_diag["nested_producer"]["raw_io_stat"])

        # Producer device missing from trial root
        with self.assertRaises(runtime.SamplingAccountingError) as ctx2:
            _run_collect("8:0 rbytes=500 wbytes=500\n", "259:1 rbytes=10 wbytes=10\n")
        self.assertTrue(any("producer_io_device_missing_from_trial_root:259:1" in r for r in ctx2.exception.diagnostics["io_accounting"]["failure_reasons"]))

        # Positive-control mode rejects legitimate zero activity
        with self.assertRaises(runtime.SamplingAccountingError) as ctx3:
            _run_collect("", "", require_positive_io=True)
        reasons3 = ctx3.exception.diagnostics["io_accounting"]["failure_reasons"]
        self.assertIn("trial_root_io_read_not_positive", reasons3)
        self.assertIn("producer_io_write_not_positive", reasons3)

        # frontier14_1_cgroup_runner.validate_trial_receipt also enforces producer_io <= trial_root_io
        r_bad = make_valid_receipt()
        r_bad["cgroup_v2"]["nested_producer"]["producer_io_write_bytes"] = r_bad["cgroup_v2"]["trial_root"]["io_write_bytes"] + 1
        val = runner.validate_trial_receipt(r_bad, self.contract)
        self.assertFalse(val.qualified)
        self.assertIn("producer_io_write_exceeds_trial_root_io_write", val.errors)

    def test_26_positive_control_io_command_and_filesystem_attribution(self):
        """v4: positive-control I/O command performs verified write+read on actual filesystem and cleans up."""
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td)
            fs_info = cgroup_preflight.describe_filesystem(work_dir)
            self.assertRegex(fs_info["st_dev"], r"^\d+:\d+$")
            target = work_dir / "probe.bin"
            cmd = cgroup_preflight._io_positive_control_command(target, size_bytes=65536)
            completed = subprocess.run(cmd, text=True, capture_output=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertFalse(target.exists(), "temporary positive-control file must be cleaned up")
            marker = "frontier-xiv1-io-positive-control:"
            line = next((l for l in completed.stdout.splitlines() if l.startswith(marker)), None)
            self.assertIsNotNone(line, completed.stdout)
            payload = json.loads(line[len(marker):])
            self.assertTrue(payload["sha256_verified"], payload)
            self.assertEqual(payload["bytes_written"], 65536)
            self.assertEqual(payload["bytes_read"], 65536)
            self.assertIn(payload["io_method"], ("o_direct", "fsync_fadvise_dontneed"))

    def test_27_preflight_orchestration_separates_cpu_memory_and_io_positive_control(self):
        """v4: complete cgroup_preflight.main() passes pure-CPU cohorts with empty io.stat and enforces positive-control I/O."""
        if os.name != "posix":
            self.skipTest("POSIX required")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cg_root = base / "cgroup"
            parent = cg_root / "frontier11"
            parent.mkdir(parents=True)
            (parent / "cgroup.controllers").write_text("cpu memory io\n", encoding="ascii")
            (parent / "cgroup.subtree_control").write_text("cpu memory io\n", encoding="ascii")
            out_json = base / "out" / "preflight.json"

            def fake_prepare(p: Path, trial_id: str):
                root = p / trial_id
                prod = root / "producer"
                prod.mkdir(parents=True)
                for node in (root, prod):
                    (node / "cgroup.controllers").write_text("cpu memory io\n", encoding="ascii")
                    (node / "cgroup.subtree_control").write_text("cpu memory io\n", encoding="ascii")
                    (node / "cgroup.procs").write_text("", encoding="ascii")
                    (node / "memory.current").write_text("8192\n", encoding="ascii")
                    (node / "memory.peak").write_text("16384\n", encoding="ascii")
                    (node / "cpu.stat").write_text("usage_usec 250000\nuser_usec 200000\nsystem_usec 50000\n", encoding="ascii")
                    # Pure-CPU cohorts have legitimately empty io.stat; positive-control gets genuine block I/O
                    if "io_positive_control" in trial_id:
                        (node / "io.stat").write_text("252:16 rbytes=65536 wbytes=65536 rios=2 wios=2\n", encoding="ascii")
                    else:
                        (node / "io.stat").write_text("", encoding="ascii")
                return {
                    "hierarchy_verified": True,
                    "parent_path": str(p),
                    "trial_root_path": str(root),
                    "producer_path": str(prod),
                    "parent_controllers": ["cpu", "io", "memory"],
                    "parent_subtree_control": ["cpu", "io", "memory"],
                    "trial_root_controllers": ["cpu", "io", "memory"],
                    "trial_root_subtree_control": ["cpu", "io", "memory"],
                    "producer_controllers": ["cpu", "io", "memory"],
                    "required_controllers": ["cpu", "memory", "io"],
                }

            def fake_cleanup(root: Path, prod: Path):
                import shutil as _shutil
                _shutil.rmtree(root, ignore_errors=True)
                return {"producer_removed": True, "trial_root_removed": True, "errors": []}

            def fake_run_in_cgroup(cmd, env, cg_dir, timeout_s=30, hierarchy_sampler=None, **_kw):
                completed = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=timeout_s, check=False)
                samples = [(i * 0.025, 8192) for i in range(49)]
                receipt = {
                    "trial_start_monotonic_s": 0.0,
                    "trial_end_monotonic_s": 1.2,
                    "observer_start_monotonic_s": 0.0,
                    "observer_end_monotonic_s": 1.2,
                    "root_samples": samples,
                    "producer_samples": samples,
                    "root_sample_count": len(samples),
                    "producer_sample_count": len(samples),
                    "sample_count": len(samples),
                    "sampling_overhead_ms": 6.0,
                    "overhead_components_ms": {"cgroup_reads": 1.0, "process_containment_checks": 5.0, "sampling_control_and_bookkeeping": 0.0},
                    "observer_backend": "native_c_session_cached",
                    "observer_provenance": runtime.native_observer_provenance(),
                    "observer_stats": {"dir_entries_scanned": 10, "stat_files_read": 2, "cache_hits": 8, "cache_evictions": 0, "cgroup_files_read": 2, "full_scans": 2},
                    "observed_pids": [os.getpid()],
                    "placement_observations": 3,
                    "escaped_pids": [],
                    "errors": [],
                }
                receipt["sampling_diagnostics"] = runtime.sampling_diagnostics(receipt, 25)
                return (
                    completed.returncode,
                    False,
                    completed.stdout,
                    completed.stderr,
                    1200.0,
                    {"cleanup_confirmed": True, "hierarchical_sampler_receipt": receipt},
                    {"placed": True, "proc_cgroup_match": True},
                )

            fast_cohorts = (
                {"name": "short_integration", "work_units": 4, "performance_gate": False, "minimum_observer_wall_ms": 0},
                {"name": "medium_fixed_work", "work_units": 8, "performance_gate": True, "minimum_observer_wall_ms": 250},
                {"name": "long_fixed_work", "work_units": 16, "performance_gate": True, "minimum_observer_wall_ms": 1000},
            )
            import contextlib, io as _io
            buf = _io.StringIO()
            with contextlib.redirect_stdout(buf), \
                 patch.object(runtime, "CGROUP_ROOT", cg_root), \
                 patch.object(cgroup_preflight, "COHORTS", fast_cohorts), \
                 patch.object(cgroup_preflight, "IO_POSITIVE_CONTROL_BYTES", 65536), \
                 patch.object(cgroup_preflight, "prepare_trial_hierarchy", side_effect=fake_prepare), \
                 patch.object(cgroup_preflight, "cleanup_hierarchy", side_effect=fake_cleanup), \
                 patch.object(cgroup_preflight.production_runner, "_run_in_cgroup", side_effect=fake_run_in_cgroup), \
                 patch.object(sys, "argv", ["cgroup_preflight.py", "--parent", str(parent), "--output", str(out_json)]):
                rc = cgroup_preflight.main()
            self.assertEqual(rc, 0)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["qualification"], "PRETRIAL_CGROUP_CALIBRATION_AND_IO_POSITIVE_CONTROL_PASS")
            self.assertEqual(len(report["cohorts"]), 3)
            self.assertEqual(report["cohorts"][1]["io_accounting"]["trial_root"]["status"], "LEGITIMATE_ZERO_ACTIVITY")
            self.assertEqual(report["io_positive_control"]["status"], "PASS")
            self.assertEqual(report["io_positive_control"]["io_accounting"]["trial_root"]["status"], "MEASURED")
            self.assertEqual(report["io_positive_control"]["io_accounting"]["trial_root"]["read_bytes"], 65536)

            # Negative check: positive-control I/O MUST fail closed when io.stat stays empty (zero activity)
            def fake_prepare_empty_io(parent_path, trial_name):
                res = fake_prepare(parent_path, trial_name)
                (Path(res["trial_root_path"]) / "io.stat").write_text("", encoding="utf-8")
                (Path(res["producer_path"]) / "io.stat").write_text("", encoding="utf-8")
                return res

            out_fail = out_json.parent / "preflight_fail.json"
            buf_fail = _io.StringIO()
            with contextlib.redirect_stdout(buf_fail), \
                 patch.object(runtime, "CGROUP_ROOT", cg_root), \
                 patch.object(cgroup_preflight, "COHORTS", fast_cohorts), \
                 patch.object(cgroup_preflight, "IO_POSITIVE_CONTROL_BYTES", 65536), \
                 patch.object(cgroup_preflight, "prepare_trial_hierarchy", side_effect=fake_prepare_empty_io), \
                 patch.object(cgroup_preflight, "cleanup_hierarchy", side_effect=fake_cleanup), \
                 patch.object(cgroup_preflight.production_runner, "_run_in_cgroup", side_effect=fake_run_in_cgroup), \
                 patch.object(sys, "argv", ["cgroup_preflight.py", "--parent", str(parent), "--output", str(out_fail)]):
                rc_fail = cgroup_preflight.main()
            self.assertEqual(rc_fail, 1)
            report_fail = json.loads(out_fail.read_text(encoding="utf-8"))
            self.assertEqual(report_fail["status"], "FAILED")
            self.assertEqual(report_fail["io_positive_control"]["status"], "FAILED")
            self.assertTrue(report_fail["io_positive_control"]["failure_reasons"])

    def test_28_downstream_three_arm_contract_accepts_measured_xiv1_memory_residency(self):
        """v4: downstream three_arm_contract accepts measured Frontier XIV.1 trapezoid memory residency when verified."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier13-calc-repo"))
        import test_frontier13
        import three_arm_contract

        bundle = test_frontier13.make_bundle("stage1")
        for trial in bundle["trials"]:
            trial["cgroup_v2"] = make_valid_receipt()["cgroup_v2"]
            ps = trial["lifecycle_accounting"]["producer_subprocess_tree"]
            ps["memory_residency_byte_seconds"] = 1390.0 * 1024 * 1024
            ps["memory_residency_status"] = "MEASURED_CGROUP_V2_MEMORY_CURRENT_TRAPEZOID"
        ok = three_arm_contract.validate_three_arm_bundle(bundle)
        self.assertTrue(ok["valid"], ok["errors"])

        # Claiming measured trapezoid without verified cgroup_v2 must fail closed
        bad_bundle = copy.deepcopy(bundle)
        del bad_bundle["trials"][0]["cgroup_v2"]
        bad = three_arm_contract.validate_three_arm_bundle(bad_bundle)
        self.assertFalse(bad["valid"])
        self.assertTrue(any("measured trapezoid" in e for e in bad["errors"]), bad["errors"])

    def test_29_reject_historical_xii1_binary_substituted_into_arm_a(self):
        """v5 Workstream B.1: historical XII.1 binary substituted into Primary A must fail closed."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier13-calc-repo"))
        sys.path.insert(0, str(repo_root / "frontier14_1"))
        import study_identity
        import test_frontier13
        import three_arm_contract

        bundle = test_frontier13.make_bundle("primary")
        bundle["pinned_identities"]["arm_identities"]["expensive_original"]["binary_sha256"] = (
            study_identity.HISTORICAL_XII1_CODING_AGENT_EVAL_SHA256
        )
        for trial in bundle["trials"]:
            if trial["engine"] == "expensive_original":
                trial["executable_binding"]["binary_sha256"] = study_identity.HISTORICAL_XII1_CODING_AGENT_EVAL_SHA256
                trial["executable_binding"]["identity"]["binary_sha256"] = study_identity.HISTORICAL_XII1_CODING_AGENT_EVAL_SHA256
        report = three_arm_contract.validate_three_arm_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertTrue(any("expensive_original" in e or "identity mismatch" in e for e in report["errors"]), report["errors"])

    def test_30_reject_historical_xiii1_binary_substituted_into_arm_b(self):
        """v5 Workstream B.2: historical XIII.1 binary substituted into Primary B must fail closed."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier13-calc-repo"))
        sys.path.insert(0, str(repo_root / "frontier14_1"))
        import study_identity
        import test_frontier13
        import three_arm_contract

        xiii1_sha = study_identity.PRIMARY_IDENTITIES["expensive_original"]["binary_sha256"]
        bundle = test_frontier13.make_bundle("primary")
        bundle["pinned_identities"]["arm_identities"]["expensive_optimized"]["binary_sha256"] = xiii1_sha
        for trial in bundle["trials"]:
            if trial["engine"] == "expensive_optimized":
                trial["executable_binding"]["binary_sha256"] = xiii1_sha
                trial["executable_binding"]["identity"]["binary_sha256"] = xiii1_sha
        report = three_arm_contract.validate_three_arm_bundle(bundle)
        self.assertFalse(report["valid"])
        self.assertTrue(any("expensive_optimized" in e or "identity mismatch" in e for e in report["errors"]), report["errors"])

    def test_31_reject_xiii1_core_archives_substituted_for_xiv1(self):
        """v5 Workstream B.3: XIII.1 core archives substituted for XIV.1 fail in download, extract, core gate, and terminal."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier13-calc-repo"))
        sys.path.insert(0, str(repo_root / "frontier14_1"))
        import orchestration as orch
        import study_identity

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Baseline role MUST structurally refuse downloading XIII.1 core archives
            baseline_meta = {
                "tag_name": study_identity.BASELINE_RELEASE_TAG,
                "draft": False,
                "prerelease": True,
                "target_commitish": study_identity.BASELINE_RELEASE_TARGET,
                "assets": [
                    {
                        "name": name,
                        "digest": "sha256:" + sha,
                        "size": size,
                        "state": "uploaded",
                        "browser_download_url": f"https://github.com/piperland/expensive-bench/releases/download/{study_identity.BASELINE_RELEASE_TAG}/{name}",
                    }
                    for name, (sha, size) in study_identity.BASELINE_EXPECTED_ASSETS.items()
                ],
            }
            meta_path = root / "baseline-release.json"
            meta_path.write_text(json.dumps(baseline_meta), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not permitted for role='baseline'"):
                orch.download_asset_by_sha(
                    meta_path,
                    study_identity.HISTORICAL_XIII1_GNU_ARCHIVE_SHA256,
                    study_identity.HISTORICAL_XIII1_GNU_ARCHIVE_SIZE,
                    root / "stale-gnu.tar.gz",
                    role="baseline",
                )
            with self.assertRaisesRegex(ValueError, "not permitted for role='baseline'"):
                orch.download_asset_by_sha(
                    meta_path,
                    study_identity.HISTORICAL_XIII1_MUSL_ARCHIVE_SHA256,
                    study_identity.HISTORICAL_XIII1_MUSL_ARCHIVE_SIZE,
                    root / "stale-musl.tar.gz",
                    role="baseline",
                )

            # 2. extract_qualification_archive rejects XIII.1 archive SHA-256
            fake_archive = root / "stale.tar.gz"
            fake_archive.write_bytes(b"stale xiii.1 archive bytes")
            with self.assertRaisesRegex(ValueError, "does not match pinned Frontier XIV.1 gnu archive"):
                orch.extract_qualification_archive(
                    fake_archive,
                    study_identity.HISTORICAL_XIII1_GNU_ARCHIVE_SHA256,
                    "gnu",
                    root / "extracted-gnu",
                )

            # 3. Terminal receipt writer rejects stale XIII.1 core-gnu qualification.json
            ev = root / "frontier13-evidence"
            (ev / "preflight" / "core-gnu").mkdir(parents=True)
            (ev / "preflight" / "core-gnu" / "qualification.json").write_text(
                json.dumps({
                    "target": "gnu",
                    "engine_commit": "dab8657660b73e9d647eea1b1bff23207baa7531",
                    "tree": "c657b14f485c16a4cccc17bd123b63c5f877e9dd",
                    "status": "PASS",
                }),
                encoding="utf-8",
            )
            term = orch.write_terminal_receipts(
                ev,
                {name: "success" for name in orch.GATE_NAMES},
                {"stage1": "skipped", "primary": "skipped", "diagnostic": "skipped"},
            )
            self.assertEqual(term["qualification_status"], "INCOMPLETE_OR_INVALID")
            self.assertTrue(any("core-gnu" in e for e in term["core_identity_errors"]), term["core_identity_errors"])

    def test_32_reject_correct_labels_paired_with_incorrect_executable_hashes(self):
        """v5 Workstream B.4: correct XIV.1/XIII.1 commit/tree/config labels paired with wrong binary SHA-256 must fail."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier13-calc-repo"))
        import test_frontier13
        import three_arm_contract

        for arm in ("expensive_original", "expensive_optimized", "firecracker"):
            bundle = test_frontier13.make_bundle("stage1")
            trial = next(t for t in bundle["trials"] if t["engine"] == arm)
            # Keep commit/tree/config_id labels completely intact, alter only executable hash
            trial["executable_binding"]["binary_sha256"] = "aa" * 32
            report = three_arm_contract.validate_three_arm_bundle(bundle)
            self.assertFalse(report["valid"], f"wrong hash for {arm} should fail")

    def test_33_reject_incorrect_diagnostic_binary_provenance(self):
        """v5 Workstream B.5: wrong diagnostic baseline or stale XIII.1 binary in profiled XIV.1 arms must fail."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier13-calc-repo"))
        sys.path.insert(0, str(repo_root / "frontier14_1"))
        import study_identity
        import test_frontier13
        import three_arm_contract

        # Case A: wrong profile_baseline provenance
        b1 = test_frontier13.make_bundle("diagnostic")
        b1["pinned_identities"]["arm_identities"]["profile_baseline"]["binary_sha256"] = (
            study_identity.HISTORICAL_XII1_CODING_AGENT_EVAL_SHA256
        )
        self.assertFalse(three_arm_contract.validate_three_arm_bundle(b1)["valid"])

        # Case B: XIII.1 binary substituted into optimized_physical_profiled (must be XIV.1!)
        b2 = test_frontier13.make_bundle("diagnostic")
        xiii1_id = copy.deepcopy(study_identity.PRIMARY_IDENTITIES["expensive_original"])
        b2["pinned_identities"]["arm_identities"]["optimized_physical_profiled"] = xiii1_id
        for t in b2["trials"]:
            if t["engine"] == "optimized_physical_profiled":
                t["executable_binding"]["binary_sha256"] = xiii1_id["binary_sha256"]
                t["executable_binding"]["identity"] = copy.deepcopy(xiii1_id)
        self.assertFalse(three_arm_contract.validate_three_arm_bundle(b2)["valid"])

    def test_34_reject_producer_and_validator_sharing_incorrect_historical_expectation(self):
        """v5 Workstream B.6: even if producer & validator share stale XII.1-vs-XIII.1 expectations, frozen handoff rejects it."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier13-calc-repo"))
        sys.path.insert(0, str(repo_root / "frontier14_1"))
        import study_identity
        import test_frontier13
        import three_arm_contract

        stale_primary = {
            "expensive_original": {
                "binary_sha256": study_identity.HISTORICAL_XII1_CODING_AGENT_EVAL_SHA256,
                "source_instrumentation_commit": study_identity.HISTORICAL_XII1_SOURCE_COMMIT,
            },
            "expensive_optimized": {
                "binary_sha256": "e1c15097bb470731621f1fe950b148db17d9fb56ccc62c4de147d8cecf488ac6",
                "source_commit": "dab8657660b73e9d647eea1b1bff23207baa7531",
                "tree": "c657b14f485c16a4cccc17bd123b63c5f877e9dd",
            },
            "firecracker": copy.deepcopy(study_identity.PRIMARY_IDENTITIES["firecracker"]),
        }
        stale_diag = {
            "profile_baseline": copy.deepcopy(study_identity.DIAGNOSTIC_IDENTITIES["profile_baseline"]),
            "optimized_physical_profiled": copy.deepcopy(stale_primary["expensive_optimized"]),
            "optimized_auto_profiled": copy.deepcopy(stale_primary["expensive_optimized"]),
        }
        # Simulate BOTH producer (make_bundle) and validator (three_arm_contract) sharing the stale XIII.1 expectation
        with patch.object(three_arm_contract, "PRIMARY_IDENTITIES", stale_primary), \
             patch.object(three_arm_contract, "ARM_IDENTITIES", stale_primary), \
             patch.object(three_arm_contract, "DIAGNOSTIC_IDENTITIES", stale_diag):
            stale_bundle = test_frontier13.make_bundle("stage1")
            report = three_arm_contract.validate_three_arm_bundle(stale_bundle)
            self.assertFalse(report["valid"])
            self.assertTrue(
                any("diverge from frozen Frontier XIV.1 handoff" in e for e in report["errors"]),
                report["errors"],
            )

    def test_35_workflow_consumed_config_and_fetch_paths_bind_authoritative_xiv1_identities(self):
        """v5: actual workflow file consumes authoritative XIV.1 identities and contains zero stale XII.1/XIII.1 core bindings."""
        repo_root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(repo_root / "frontier14_1"))
        import study_identity

        wf_text = (repo_root / ".github" / "workflows" / "frontier-vii-c9398b3f-coding-agent-v3.yml").read_text(encoding="utf-8")
        # Must NOT reference XII.1 release/binary or XIII.1 core qualification archives
        self.assertNotIn("qualification-xii.1-1d9a990e", wf_text)
        self.assertNotIn(study_identity.HISTORICAL_XII1_CODING_AGENT_EVAL_SHA256, wf_text)
        self.assertNotIn(study_identity.HISTORICAL_XIII1_GNU_ARCHIVE_SHA256, wf_text)
        self.assertNotIn(study_identity.HISTORICAL_XIII1_MUSL_ARCHIVE_SHA256, wf_text)
        # Must bind exact XIV.1 candidate binary, XIV.1 GNU/musl archives, XIII.1 Arm A binary, and Firecracker v1.18.0
        self.assertIn(study_identity.PRIMARY_IDENTITIES["expensive_original"]["binary_sha256"], wf_text)
        self.assertIn(study_identity.PRIMARY_IDENTITIES["expensive_optimized"]["binary_sha256"], wf_text)
        self.assertIn(study_identity.PRIMARY_IDENTITIES["firecracker"]["binary_sha256"], wf_text)
        self.assertIn(study_identity.ARCHIVE_SHA256["gnu"], wf_text)
        self.assertIn(study_identity.ARCHIVE_SHA256["musl"], wf_text)
        self.assertIn("--role candidate", wf_text)
        self.assertIn("--role baseline", wf_text)
        self.assertIn("extract-qualification-archive", wf_text)
        # Must preserve 1+18+3 triplet protocol and 46 GNU/musl core tests
        self.assertIn("--qualification-stage stage1 --pairs 1 --competitive", wf_text)
        self.assertIn("--qualification-stage primary --pairs 18 --competitive", wf_text)
        self.assertIn("--qualification-stage diagnostic --pairs 3 --competitive --diagnostic-mode", wf_text)
        self.assertIn("core_suite=23/23", wf_text)

if __name__ == "__main__":
    unittest.main(verbosity=2)
