#!/usr/bin/env python3
"""
Cross-language producer/consumer contract tests for scripts/bench-warm-comparison.py
(EXP-VII-07 / EXP-VII-08 / EXP-VII-12 / EXP-VII-14..21).

Consumes REAL Rust-serialized JSON fixtures (`fixtures/rust_producer_contract_v1.json`)
emitted by `crates/expensive-vmm/tests/contract_fixtures.rs` and producer-shaped
coding-agent schemas matching `coding_agent_eval.rs` and
`scripts/run-coding-agent-firecracker.py`.
"""

import copy
import hashlib
import importlib.util
import json
import math
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "bench-warm-comparison.py"
REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "fixtures" / "comparison-fixture-v1.manifest.json"
RUST_FIXTURE_PATH = REPO_ROOT / "fixtures" / "rust_producer_contract_v1.json"

SPEC = importlib.util.spec_from_file_location("bench_warm_comparison", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def load_rust_fixtures() -> dict:
    assert RUST_FIXTURE_PATH.exists(), (
        f"missing real Rust producer fixture: {RUST_FIXTURE_PATH}"
    )
    return json.loads(RUST_FIXTURE_PATH.read_text(encoding="utf-8"))


def make_producer_coding_agent_report(engine: str) -> dict:
    """Matches exact output schemas of coding_agent_eval.rs and run-coding-agent-firecracker.py."""
    steps = []
    for name in MOD.CODING_AGENT_EXPECTED_STEPS:
        entry = {"step": name, "elapsed_ms": 12.5, "ok": True}
        if engine == "expensive":
            entry["output"] = f"OK:{name}"
        steps.append(entry)

    base = {
        "runtime": "expensive" if engine == "expensive" else "firecracker-v1.18.0",
        "memory_mib": 256,
        "vcpus": 1,
        "provision_to_ready_ms": 120.5,
        "extract_ms": 15.2,
        "compile_and_initial_test_ms": 210.4,
        "edit_recompile_and_verify_ms": 95.1,
        "simulated_model_idle_ms": 250.0,
        "snapshot_create_ms": 42.3,
        "snapshot_manifest_bytes": 4096,
        "snapshot_memory_bytes": 268435456,
        "restore_ms": 3.5,
        "restore_to_first_cmd_ms": 12.1,
        "followup_verify_ms": 18.7,
        "destroy_ms": 4.2,
        "total_wall_ms": 790.0,
        "peak_rss_kib": 45000,
        "host_disk_persisted": True,
        "steps": steps,
    }
    if engine == "expensive":
        base.update(
            {
                "snapshot_memory_allocated_bytes": 134217728,
                "fd_before": 12,
                "fd_after": 12,
                "rss_after_destroy_kib": 8192,
                "cpu_user_ms": 120.0,
                "cpu_sys_ms": 35.0,
            }
        )
    return base


def make_fc_controlled_crm(expected_workers: int, methodology: str, pss_sup: int, pss_workers: int) -> dict:
    return {
        "phase": MOD.CONTROLLED_RESIDENT_PHASE,
        "scope": MOD.PROCESS_SCOPE_SUPERVISOR_AND_ALL_WORKERS,
        "methodology": methodology,
        "expected_worker_count": expected_workers,
        "workers_reached_barrier": expected_workers,
        "workers_captured_while_resident": expected_workers,
        "workers_succeeded": expected_workers,
        "observed_worker_count": expected_workers,
        "unavailable_worker_count": 0,
        "supervisor_observed": True,
        "cohort_coverage_ratio": 1.0,
        "coverage_ratio": 1.0,
        "barrier_timed_out": False,
        "coordination_succeeded": True,
        "all_workloads_succeeded": True,
        "capacity_measurement_valid": True,
        "invalidity_reason": None,
        "supervisor_pss_kib": pss_sup,
        "workers_aggregate_pss_kib": pss_workers,
        "simultaneous_aggregate_pss_kib": pss_sup + pss_workers,
    }


class TestCrossLanguageContract(unittest.TestCase):
    # --- EXP-VII-19: Controlled memory report integration ---

    def test_real_rust_controlled_memory_fixture_validates_without_defaults(self) -> None:
        fx = load_rust_fixtures()
        crm_valid = fx["controlled_resident_memory_valid"]
        self.assertEqual(crm_valid["expected_worker_count"], 2)
        self.assertEqual(crm_valid["phase"], "controlled_simultaneous_resident_barrier")
        self.assertEqual(crm_valid["methodology"], MOD.EXPENSIVE_CONTROLLED_METHODOLOGY)

        desc = MOD.extract_capacity_memory_descriptor(
            {"controlled_resident_memory": crm_valid}, "expensive"
        )
        self.assertTrue(desc["valid"], f"real Rust valid CRM rejected: {desc['omission_reason']}")
        self.assertEqual(desc["cohort_size"], 2)
        self.assertEqual(desc["phase"], "controlled_simultaneous_resident_barrier")
        self.assertEqual(desc["methodology"], MOD.EXPENSIVE_CONTROLLED_METHODOLOGY)
        self.assertEqual(desc["pss_kib"], 34_500)

        # Coordination-failed real Rust fixture MUST invalidate memory measurement
        crm_fail = fx["controlled_resident_memory_coordination_failed"]
        desc_fail = MOD.extract_capacity_memory_descriptor(
            {"controlled_resident_memory": crm_fail}, "expensive"
        )
        self.assertFalse(desc_fail["valid"])
        self.assertIsNone(desc_fail["pss_kib"])
        self.assertIn("barrier_timed_out", desc_fail["omission_reason"])
        self.assertIn("barrier_coordination_failed", desc_fail["omission_reason"])

        # Missing producer fields must NEVER fall back to default labels
        incomplete = copy.deepcopy(crm_valid)
        del incomplete["methodology"]
        del incomplete["expected_worker_count"]
        desc_inc = MOD.extract_capacity_memory_descriptor(
            {"controlled_resident_memory": incomplete}, "expensive"
        )
        self.assertFalse(desc_inc["valid"])
        self.assertIn("missing_or_empty_methodology", desc_inc["omission_reason"])
        self.assertIn("missing_or_invalid_expected_worker_count", desc_inc["omission_reason"])

    def test_distinct_methodologies_preserve_per_engine_pss_and_omit_ratio(self) -> None:
        fx = load_rust_fixtures()
        exp_crm = fx["controlled_resident_memory_valid"]
        fc_crm = make_fc_controlled_crm(
            expected_workers=2,
            methodology=MOD.FIRECRACKER_CONTROLLED_METHODOLOGY,
            pss_sup=5_000,
            pss_workers=25_000,
        )
        comp = MOD.build_comparison(
            {"status": "PASS", "controlled_resident_memory": exp_crm, "report": {"aggregate_wall_us": 195_000.0}},
            {"status": "PASS", "controlled_resident_memory": fc_crm, "report": {"aggregate_wall_us": 100_000.0}},
        )
        self.assertEqual(comp["memory_qualification_status"], "VALID")
        self.assertEqual(comp["comparative_qualification_status"], "OMITTED_METHODOLOGY_MISMATCH")
        self.assertEqual(comp["metrics"]["expensive_valid_simultaneous_pss_kib"], 34_500)
        self.assertEqual(comp["metrics"]["firecracker_valid_simultaneous_pss_kib"], 30_000)
        self.assertIsNone(comp["metrics"]["pss_ratio_expensive_over_firecracker"])
        self.assertIn("methodology_mismatch", comp["metrics"]["memory_ratio_omitted_reason"])
        self.assertIn(MOD.EXPENSIVE_CONTROLLED_METHODOLOGY, comp["metrics"]["memory_ratio_omitted_reason"])
        self.assertIn(MOD.FIRECRACKER_CONTROLLED_METHODOLOGY, comp["metrics"]["memory_ratio_omitted_reason"])

    def test_matching_methodology_and_cohort_computes_ratio(self) -> None:
        fx = load_rust_fixtures()
        exp_crm = fx["controlled_resident_memory_valid"]
        fc_crm = make_fc_controlled_crm(
            expected_workers=2,
            methodology=MOD.EXPENSIVE_CONTROLLED_METHODOLOGY,
            pss_sup=4_500,
            pss_workers=23_100,
        )
        comp = MOD.build_comparison(
            {"status": "PASS", "controlled_resident_memory": exp_crm, "report": {"aggregate_wall_us": 200_000.0}},
            {"status": "PASS", "controlled_resident_memory": fc_crm, "report": {"aggregate_wall_us": 100_000.0}},
        )
        self.assertEqual(comp["memory_qualification_status"], "VALID")
        self.assertEqual(comp["comparative_qualification_status"], "QUALIFIED")
        self.assertAlmostEqual(comp["metrics"]["pss_ratio_expensive_over_firecracker"], 1.25)
        self.assertIsNone(comp["metrics"]["memory_ratio_omitted_reason"])

    # --- EXP-VII-14: Supervisor-only or smaller cohort rejected ---

    def test_collector_rejects_supervisor_only_or_smaller_cohort_for_capacity(self) -> None:
        c = MOD.SampledPssCollector(
            interval_ms=5.0, include_self_pid=True, required_full_cohort_processes=5
        )
        c.record_observations(
            5,
            [("observed", 4096), ("permission_denied", None), ("exited", None), ("malformed", None)],
            120.0,
        )
        c.record_observations(1, [("observed", 3000)], 40.0)
        c.record_observations(2, [("observed", 3000), ("observed", 7000)], 50.0)
        s = c.summarize()
        self.assertFalse(s["capacity_measurement_valid"])
        self.assertIsNone(s["peak_valid_aggregate_pss_kib"])
        self.assertEqual(s["full_cohort_complete_passes"], 0)
        self.assertEqual(s["diagnostic_complete_passes"], 2)

        c.record_observations(5, [("observed", 3000)] + [("observed", 8000)] * 4, 90.0)
        s2 = c.summarize()
        self.assertTrue(s2["capacity_measurement_valid"])
        self.assertEqual(s2["peak_valid_aggregate_pss_kib"], 35000)

    # --- EXP-VII-20: Coding-agent report integration (real `step` key + non-finite checks) ---

    def test_coding_agent_validator_matches_real_step_schema_and_rejects_defects(self) -> None:
        for engine in ("expensive", "firecracker"):
            ok, errs = MOD.validate_coding_agent_report(
                make_producer_coding_agent_report(engine), engine
            )
            self.assertTrue(ok, f"real producer-shaped {engine} report rejected: {errs}")

        # Reject legacy `name` key instead of real `step` key
        r_legacy = make_producer_coding_agent_report("firecracker")
        r_legacy["steps"][0] = {"name": "extract_repo", "elapsed_ms": 10.0, "ok": True}
        ok, errs = MOD.validate_coding_agent_report(r_legacy, "firecracker")
        self.assertFalse(ok)
        self.assertTrue(any("uses_legacy_name_key_instead_of_step" in e for e in errs))

        # Reject NaN / Inf values
        r_nan = make_producer_coding_agent_report("expensive")
        r_nan["restore_ms"] = math.nan
        r_nan["steps"][1]["elapsed_ms"] = math.inf
        ok, errs = MOD.validate_coding_agent_report(r_nan, "expensive")
        self.assertFalse(ok)
        self.assertTrue(any("invalid_or_non_finite_metric:restore_ms" in e for e in errs))
        self.assertTrue(any("step_invalid_elapsed_ms:compile_and_initial_test" in e for e in errs))

        # Reject failed step, host_disk_persisted=False, FD leak, missing output
        r_bad = make_producer_coding_agent_report("expensive")
        r_bad["steps"][2]["ok"] = False
        del r_bad["steps"][3]["output"]
        r_bad["host_disk_persisted"] = False
        r_bad["fd_after"] = r_bad["fd_before"] + 1
        ok, errs = MOD.validate_coding_agent_report(r_bad, "expensive")
        self.assertFalse(ok)
        self.assertTrue(any("step_failed:edit_recompile_verify" in e for e in errs))
        self.assertTrue(any("step_missing_output_string:restored_first_cmd" in e for e in errs))
        self.assertIn("host_disk_persisted_not_true", errs)
        self.assertTrue(any("fd_leak_detected" in e for e in errs))

    # --- EXP-VII-21: Real nested IsolatedWarmRunReport lifecycle integration ---

    def test_real_rust_lifecycle_fixture_extracts_nested_worker_report(self) -> None:
        fx = load_rust_fixtures()
        summary = fx["isolated_warm_bench_summary"]
        phases = MOD.extract_expensive_phases(summary)

        self.assertEqual(phases["valid_worker_count"], 2)
        self.assertAlmostEqual(phases["phase_1_base_boot_to_guest_ready_us"], 62_000.0)
        self.assertAlmostEqual(phases["phase_2_snapshot_creation_us"], 14_500.0)
        self.assertAlmostEqual(phases["phase_3_template_preparation_us"], 18_500.0)
        self.assertAlmostEqual(phases["phase_4_disk_preparation_us"]["per_worker"]["median_us"], 470.0)

        p5 = phases["phase_5_worker_creation_and_restore_us"]
        # KVM restore alone (2500/2600 -> 2550) MUST remain distinct from complete verify+restore
        self.assertAlmostEqual(p5["kvm_restore_only_us"]["median_us"], 2_550.0)
        self.assertAlmostEqual(p5["memory_verify_us"]["median_us"], 96_050.0)
        self.assertAlmostEqual(p5["disk_hash_us"]["median_us"], 11_550.0)
        self.assertAlmostEqual(
            p5["complete_worker_verify_and_restore_us"]["median_us"],
            96_050.0 + 11_550.0 + 2_550.0,
        )
        self.assertAlmostEqual(
            phases["phase_6_guest_readiness_and_workload_us"]["guest_ready_phase_us"]["median_us"],
            1_250.0,
        )
        self.assertAlmostEqual(
            phases["phase_6_guest_readiness_and_workload_us"]["guest_ready_cumulative_us"]["median_us"],
            112_050.0,
        )
        self.assertAlmostEqual(phases["phase_7_complete_cleanup_us"]["median_us"], 950.0)

        # Missing stage measurement must return status="unavailable", NEVER 0.0
        missing_stage = copy.deepcopy(summary)
        del missing_stage["workers"][1]["worker_report"]["guest_ready_phase_us"]
        phases_missing = MOD.extract_expensive_phases(missing_stage)
        grp = phases_missing["phase_6_guest_readiness_and_workload_us"]["guest_ready_phase_us"]
        self.assertEqual(grp["status"], "unavailable")
        self.assertEqual(grp["count"], 0)
        self.assertIsNone(grp["median_us"])

        # Flattened fake worker lacking nested `worker_report` must be rejected
        fake_flat = {
            "workers": [
                {"exit_code": 0, "timed_out": False, "reaped": True, "disk_cleaned_up": True, "restore_us": 100.0}
            ]
        }
        phases_flat = MOD.extract_expensive_phases(fake_flat)
        self.assertEqual(phases_flat["valid_worker_count"], 0)
        self.assertEqual(
            phases_flat["phase_5_worker_creation_and_restore_us"]["kvm_restore_only_us"]["status"],
            "unavailable",
        )

    # --- EXP-VII-15: Fixture provenance & strict-qualification gate ---

    def test_fixture_provenance_and_strict_qualification_gate(self) -> None:
        manifest_data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(manifest_data["fixture_id"], "expensive-comparison-warm-v1")
        self.assertEqual(
            manifest_data["artifacts"]["initramfs"]["sha256"], MOD.COMPARISON_V1_INITRAMFS_SHA256
        )
        self.assertEqual(
            manifest_data["artifacts"]["disk"]["sha256"], MOD.COMPARISON_V1_DISK_SHA256
        )

        # Strict qualification without --fixture-manifest must fail closed with exit 1 INCOMPLETE
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--strict-qualification",
                "--workload",
                "warm-clone",
                "--kernel",
                "/nonexistent/vmlinux",
                "--initramfs",
                "/nonexistent/initramfs",
                "--disk",
                "/nonexistent/disk.ext4",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["run_mode"], "strict_qualification")
        self.assertEqual(data["status"], "INCOMPLETE")
        self.assertEqual(data["comparative_qualification_status"], "INCOMPLETE")

        # Tampered manifest digest fails closed
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            k = td / "vmlinux"
            i = td / "initramfs.cpio.gz"
            d = td / "disk.ext4"
            k.write_bytes(b"k")
            i.write_bytes(b"tampered")
            d.write_bytes(b"d")
            m = td / "m.json"
            m.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "fixture_id": "t",
                        "fixture_role": "minimal_warm_comparison",
                        "compatible_workloads": ["warm-clone"],
                        "artifacts": {
                            "initramfs": {"size_bytes": 4, "sha256": hashlib.sha256(b"real").hexdigest()},
                            "disk": {"size_bytes": 1, "sha256": hashlib.sha256(b"d").hexdigest()},
                        },
                    }
                ),
                encoding="utf-8",
            )
            ok, _, reason = MOD.validate_fixture_provenance("warm-clone", k, i, d, m)
            self.assertFalse(ok)
            self.assertIn("fixture_manifest_sha256_mismatch", reason)

    def test_cli_fails_closed_blocked_without_kvm(self) -> None:
        for workload in ("warm-clone", "coding-agent"):
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--workload",
                    workload,
                    "--kernel",
                    "/nonexistent/vmlinux",
                    "--initramfs",
                    "/nonexistent/initramfs",
                    "--disk",
                    "/nonexistent/disk.ext4",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema_version"], MOD.SCHEMA_VERSION)
            self.assertEqual(data["status"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
