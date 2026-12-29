#!/usr/bin/env python3
"""Strict offline validator for Frontier XI calc-repo-build-test-v1 paired trials.

Enforces:
  1. Complete cgroup v2 accounting (cpu, memory, io verified in parent and child)
     with zero RSS-to-cgroup substitution and zero fallback for unavailable I/O.
  2. Strict separation of whole-trial cgroup CPU/I/O from unmeasured per-phase
     useful-work counters, disjoint producer phase timing, and separate disk_clone_ms.
  3. Exact per-engine guest PATH/toolchain/persistence provenance and distinct
     handling of the expected initial test failure (FAIL pow(3,4)=3, EXIT=1).
  4. Declared 15-pair (30-trial) schedule completeness in --competitive mode,
     accurate SIGKILL vs OOM classification, and retention of every non-COMPLETED trial.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "frontier11-calc-repo-paired-v2"
REQUIRED_PAIRS_COMPETITIVE = 15
REQUIRED_TRIALS_COMPETITIVE = 30
REQUIRED_PAIRS_STAGE1 = 1
REQUIRED_TRIALS_STAGE1 = 2
REQUIRED_ENGINES = ("expensive", "firecracker")
REQUIRED_CGROUP_CONTROLLERS = ("cpu", "memory", "io")

ALLOWED_STATUSES = {
    "COMPLETED",
    "UNATTEMPTED",
    "INCOMPLETE_HOLD",
    "FAILED",
    "TIMEOUT",
    "OOM_KILLED",
    "UNKNOWN_SIGNAL_TERMINATION",
    "OUTPUT_MISMATCH",
    "PHASE_OVERLAP_ERROR",
}

REQUIRED_TIMING_PHASES = (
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

STEP_TO_PHASE_FIELD = {
    "extract_repo": "extract_ms",
    "compile_and_initial_test": "compile_and_initial_test_ms",
    "edit_recompile_verify": "edit_recompile_and_verify_ms",
    "restored_first_cmd": "restore_to_first_cmd_ms",
    "followup_verify": "followup_verify_ms",
}

STEP_REQUIRED_MARKERS = {
    "extract_repo": ("calc.c", "calc.h", "main.c"),
    "compile_and_initial_test": ("FAIL pow(3,4)=3", "TESTS_FAIL:1", "EXIT=1"),
    "edit_recompile_verify": ("TESTS_PASS:3/3",),
    "restored_first_cmd": ("CALC_OUT:81",),
    "followup_verify": ("TESTS_PASS:3/3", "AGENT_PERSIST_MARKER_OK"),
}

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

PHASE_SUM_TOLERANCE_MS = 2.0
STEP_PHASE_TOLERANCE_MS = 0.1


def _is_finite_nonneg(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0.0
    )


def _is_nonneg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _validate_pinned_identities(bundle: dict[str, Any], errors: list[str], competitive: bool) -> None:
    ident = bundle.get("pinned_identities")
    if not isinstance(ident, dict):
        errors.append("bundle.pinned_identities must be an object")
        return

    commit = ident.get("expensive_commit")
    if not isinstance(commit, str) or (competitive and not HEX40_RE.match(commit)):
        errors.append(f"pinned_identities.expensive_commit invalid: {commit!r}")

    fc_ver = ident.get("firecracker_version")
    if not isinstance(fc_ver, str) or not fc_ver.strip():
        errors.append(f"pinned_identities.firecracker_version invalid: {fc_ver!r}")

    for key in ("kernel_sha256", "initramfs_sha256", "agent_ext4_sha256", "repo_tar_sha256"):
        val = ident.get(key)
        if not isinstance(val, str) or not HEX64_RE.match(val):
            errors.append(f"pinned_identities.{key} must be 64-char lowercase hex, got {val!r}")

    instr_commit = ident.get("expensive_instrumentation_commit")
    if instr_commit is not None:
        if not isinstance(instr_commit, str) or not HEX40_RE.match(instr_commit):
            errors.append(f"pinned_identities.expensive_instrumentation_commit invalid: {instr_commit!r}")
        elif instr_commit == commit:
            errors.append(
                "pinned_identities.expensive_instrumentation_commit must be distinct from frozen expensive_commit "
                "(instrumented executable must never be represented as original frozen executable)"
            )
        bin_sha = ident.get("expensive_binary_sha256")
        if not isinstance(bin_sha, str) or not HEX64_RE.match(bin_sha):
            errors.append(f"pinned_identities.expensive_binary_sha256 must be 64-char hex when instrumented, got {bin_sha!r}")
        if competitive and bundle.get("expensive_retain_work_disk") is False:
            errors.append(
                "strict qualification with instrumented executable requires expensive_retain_work_disk == True"
            )
        if "instrumentation_overhead_disclosure" in bundle:
            disc = bundle.get("instrumentation_overhead_disclosure")
            if not isinstance(disc, dict):
                errors.append("instrumentation_overhead_disclosure must be an object when present")
            else:
                if disc.get("instrumented") is not True:
                    errors.append("instrumentation_overhead_disclosure.instrumented must be True")
                if disc.get("engine_core_modified") is not False:
                    errors.append("instrumentation_overhead_disclosure.engine_core_modified must be False")
                if disc.get("instrumentation_commit") != instr_commit:
                    errors.append(
                        f"instrumentation_overhead_disclosure.instrumentation_commit={disc.get('instrumentation_commit')!r} "
                        f"!= pinned {instr_commit!r}"
                    )
                if disc.get("binary_sha256") != bin_sha:
                    errors.append(
                        f"instrumentation_overhead_disclosure.binary_sha256={disc.get('binary_sha256')!r} "
                        f"!= pinned {bin_sha!r}"
                    )
                sources = disc.get("overhead_sources")
                if not isinstance(sources, list) or not sources:
                    errors.append("instrumentation_overhead_disclosure.overhead_sources must be a non-empty list")
                policy = disc.get("attribution_policy")
                if not isinstance(policy, str) or not policy.strip():
                    errors.append("instrumentation_overhead_disclosure.attribution_policy must be non-empty")


def _validate_cgroup_and_accounting(
    trial: dict[str, Any],
    tid: str,
    errors: list[str],
    competitive: bool,
) -> None:
    acct = trial.get("accounting")
    if not isinstance(acct, dict):
        errors.append(f"{tid}: missing accounting object")
        return

    if acct.get("scope") not in ("producer_subprocess_tree", "whole_trial"):
        errors.append(
            f"{tid}: accounting.scope must be 'producer_subprocess_tree' or 'whole_trial', got {acct.get('scope')!r}"
        )
    if acct.get("memory_peak_is_residency_time") is True:
        errors.append(f"{tid}: memory peak must never be presented as memory residency time")
    if acct.get("composite_cost_usd") is not None:
        errors.append(f"{tid}: overlapping CPU/memory composite_cost_usd is forbidden")

    if acct.get("cgroup_substituted") is not False:
        errors.append(f"{tid}: RSS-to-cgroup substitution is forbidden (cgroup_substituted={acct.get('cgroup_substituted')!r})")

    # Validate phase_accounting separation
    phase_acct = trial.get("phase_accounting")
    if not isinstance(phase_acct, dict):
        errors.append(f"{tid}: missing phase_accounting object")
    else:
        if phase_acct.get("status") != "UNMEASURED_FROZEN_BINARY":
            errors.append(
                f"{tid}: phase_accounting.status must be 'UNMEASURED_FROZEN_BINARY' "
                f"(cannot relabel whole-trial totals as useful-work), got {phase_acct.get('status')!r}"
            )
        for pkey in ("useful_work_cpu_ms", "useful_work_io_read_bytes", "useful_work_io_write_bytes"):
            if phase_acct.get(pkey) is not None:
                errors.append(
                    f"{tid}: phase_accounting.{pkey} must be null for frozen binaries (got {phase_acct.get(pkey)!r})"
                )

    if not competitive:
        return

    # Strict competitive cgroup v2 checks
    if acct.get("source") != "cgroup_v2":
        errors.append(f"{tid}: competitive mode requires accounting.source == 'cgroup_v2', got {acct.get('source')!r}")

    if acct.get("cgroup_v2_verified") is not True:
        errors.append(f"{tid}: competitive mode requires accounting.cgroup_v2_verified == True")

    if acct.get("accounting_complete") is not True:
        errors.append(f"{tid}: competitive mode requires accounting.accounting_complete == True")

    controllers_verified = acct.get("controllers_verified")
    if not isinstance(controllers_verified, list) or not all(c in controllers_verified for c in REQUIRED_CGROUP_CONTROLLERS):
        errors.append(
            f"{tid}: accounting.controllers_verified must include {list(REQUIRED_CGROUP_CONTROLLERS)}, "
            f"got {controllers_verified!r}"
        )

    cg_ver = trial.get("cgroup_verification")
    if not isinstance(cg_ver, dict):
        errors.append(f"{tid}: missing cgroup_verification object")
    else:
        if cg_ver.get("parent_verified") is not True or cg_ver.get("child_verified") is not True or cg_ver.get("verified") is not True:
            errors.append(f"{tid}: cgroup_verification must confirm parent_verified, child_verified, and verified")
        parent_sub = cg_ver.get("parent_subtree_control")
        child_ctrl = cg_ver.get("child_controllers")
        if not isinstance(parent_sub, list) or not all(c in parent_sub for c in REQUIRED_CGROUP_CONTROLLERS):
            errors.append(f"{tid}: parent_subtree_control missing required controllers: {parent_sub!r}")
        if not isinstance(child_ctrl, list) or not all(c in child_ctrl for c in REQUIRED_CGROUP_CONTROLLERS):
            errors.append(f"{tid}: child_controllers missing required controllers: {child_ctrl!r}")

    if not _is_finite_nonneg(acct.get("trial_host_cpu_ms")):
        errors.append(f"{tid}: missing or invalid cgroup trial_host_cpu_ms: {acct.get('trial_host_cpu_ms')!r}")

    if not _is_nonneg_int(acct.get("cgroup_memory_peak_bytes")) or acct.get("cgroup_memory_peak_bytes", 0) <= 0:
        errors.append(
            f"{tid}: missing or invalid cgroup_memory_peak_bytes (must be > 0 bytes from memory.peak): "
            f"{acct.get('cgroup_memory_peak_bytes')!r}"
        )

    for io_key in ("trial_io_read_bytes", "trial_io_write_bytes"):
        if not _is_nonneg_int(acct.get(io_key)):
            errors.append(f"{tid}: missing or invalid cgroup {io_key}: {acct.get(io_key)!r}")


def _validate_timing(trial: dict[str, Any], tid: str, errors: list[str]) -> None:
    timing = trial.get("timing")
    if not isinstance(timing, dict):
        errors.append(f"{tid}: missing timing object")
        return

    if not _is_finite_nonneg(timing.get("disk_clone_ms")):
        errors.append(f"{tid}: timing.disk_clone_ms must be a non-negative number, got {timing.get('disk_clone_ms')!r}")
    e2e = timing.get("end_to_end_trial_wall_ms")
    if e2e is not None:
        if not _is_finite_nonneg(e2e):
            errors.append(f"{tid}: timing.end_to_end_trial_wall_ms must be non-negative, got {e2e!r}")
        elif _is_finite_nonneg(timing.get("producer_total_wall_ms")) and float(e2e) + 0.1 < float(timing["producer_total_wall_ms"]):
            errors.append(
                f"{tid}: timing.end_to_end_trial_wall_ms={e2e} < producer_total_wall_ms={timing['producer_total_wall_ms']}"
            )

    prod_total = timing.get("producer_total_wall_ms")
    if not _is_finite_nonneg(prod_total) or prod_total <= 0.0:
        errors.append(f"{tid}: timing.producer_total_wall_ms must be > 0, got {prod_total!r}")
        return

    phase_sum = 0.0
    for phase in REQUIRED_TIMING_PHASES:
        val = timing.get(phase)
        if not _is_finite_nonneg(val):
            errors.append(f"{tid}: timing.{phase} must be a non-negative number, got {val!r}")
            return
        phase_sum += float(val)

    # Disjointness check against producer_total_wall_ms
    if phase_sum > float(prod_total) + PHASE_SUM_TOLERANCE_MS:
        errors.append(
            f"{tid}: overlapping phases detected: sum(10 phases)={phase_sum:.3f}ms > "
            f"producer_total_wall_ms={float(prod_total):.3f}ms + {PHASE_SUM_TOLERANCE_MS}ms"
        )

    # Verify reported derived sums match exact disjoint definitions
    expected_useful = (
        float(timing["extract_ms"])
        + float(timing["compile_and_initial_test_ms"])
        + float(timing["edit_recompile_and_verify_ms"])
        + float(timing["restore_to_first_cmd_ms"])
        + float(timing["followup_verify_ms"])
    )
    if _is_finite_nonneg(timing.get("useful_work_wall_ms")):
        if abs(float(timing["useful_work_wall_ms"]) - expected_useful) > STEP_PHASE_TOLERANCE_MS:
            errors.append(
                f"{tid}: useful_work_wall_ms={timing['useful_work_wall_ms']} does not match "
                f"disjoint sum={expected_useful:.3f}"
            )
    else:
        errors.append(f"{tid}: missing timing.useful_work_wall_ms")

    # Verify step elapsed_ms matches top-level phase durations (proves restore_to_first_cmd_ms
    # and restore_ms are disjoint and not double-counted)
    steps = trial.get("steps")
    if not isinstance(steps, list) or len(steps) != 5:
        errors.append(f"{tid}: COMPLETED trial must contain exactly 5 steps")
        return

    step_by_name = {s.get("step"): s for s in steps if isinstance(s, dict)}
    for step_name, phase_field in STEP_TO_PHASE_FIELD.items():
        s = step_by_name.get(step_name)
        if s is None:
            errors.append(f"{tid}: missing required step '{step_name}'")
            continue
        s_ms = s.get("elapsed_ms")
        p_ms = timing.get(phase_field)
        if not _is_finite_nonneg(s_ms) or not _is_finite_nonneg(p_ms):
            errors.append(f"{tid}: invalid elapsed_ms on step '{step_name}'")
            continue
        if abs(float(s_ms) - float(p_ms)) > STEP_PHASE_TOLERANCE_MS:
            errors.append(
                f"{tid}: step '{step_name}' elapsed_ms={float(s_ms):.3f}ms mismatches "
                f"timing.{phase_field}={float(p_ms):.3f}ms (possible phase overlap)"
            )


def _validate_verification(trial: dict[str, Any], tid: str, errors: list[str], competitive: bool = True, expected_input_disk_sha256: str | None = None) -> None:
    engine = trial.get("engine")
    ver = trial.get("verification")
    if not isinstance(ver, dict):
        errors.append(f"{tid}: missing verification object")
        return

    if ver.get("expected_initial_test_failure_observed") is not True:
        errors.append(f"{tid}: expected_initial_test_failure_observed must be True on COMPLETED trial")

    if ver.get("harness_failure") is not False:
        errors.append(f"{tid}: harness_failure must be False on COMPLETED trial")

    if ver.get("all_five_steps_verified") is not True:
        errors.append(f"{tid}: all_five_steps_verified must be True on COMPLETED trial")

    if ver.get("host_disk_persisted") is not True:
        errors.append(f"{tid}: host_disk_persisted must be True on COMPLETED trial")

    # Verify exact markers on all 5 steps
    steps = trial.get("steps") or []
    step_by_name = {s.get("step"): s for s in steps if isinstance(s, dict)}
    for step_name, markers in STEP_REQUIRED_MARKERS.items():
        s = step_by_name.get(step_name)
        if not s:
            continue
        if s.get("ok") is not True:
            errors.append(f"{tid}: step '{step_name}' ok is not True")
        out = str(s.get("output", ""))
        for marker in markers:
            if marker not in out:
                errors.append(f"{tid}: step '{step_name}' output missing required marker {marker!r}")

    # Verify guest PATH provenance without assumed metadata injection
    gp_ver = ver.get("guest_path_verification")
    if not isinstance(gp_ver, dict):
        errors.append(f"{tid}: missing verification.guest_path_verification")
    else:
        mode = gp_ver.get("mode")
        if engine == "firecracker":
            if mode != "observed_guest_preflight":
                errors.append(f"{tid}: firecracker guest_path_verification.mode must be 'observed_guest_preflight'")
            if gp_ver.get("guest_path") != "/usr/bin:/bin":
                errors.append(f"{tid}: firecracker guest_path must be '/usr/bin:/bin', got {gp_ver.get('guest_path')!r}")
            if gp_ver.get("fixture_preflight_ok") is not True:
                errors.append(f"{tid}: firecracker fixture_preflight_ok must be True")
        elif engine in ("expensive", "expensive_original", "expensive_optimized"):
            if mode == "frozen_binary_explicit_gcc_path":
                if gp_ver.get("guest_path") is not None:
                    errors.append(
                        f"{tid}: expensive frozen_binary_explicit_gcc_path must not inject assumed guest_path "
                        f"(got {gp_ver.get('guest_path')!r})"
                    )
            elif mode == "observed_guest_preflight":
                if not isinstance(gp_ver.get("guest_path"), str) or not gp_ver.get("guest_path"):
                    errors.append(f"{tid}: expensive observed_guest_preflight requires non-empty guest_path")
            else:
                errors.append(f"{tid}: invalid expensive guest_path_verification.mode: {mode!r}")

    # Verify host disk persistence provenance (strict separation of producer vs independent verification)
    hd_ver = ver.get("host_disk_persistence_verification")
    if not isinstance(hd_ver, dict) or hd_ver.get("producer_reported") is not True:
        errors.append(f"{tid}: missing or unverified host_disk_persistence_verification")
    else:
        prod_v = hd_ver.get("producer_verification")
        indep_v = hd_ver.get("independent_verification")
        if not isinstance(prod_v, dict):
            errors.append(f"{tid}: missing host_disk_persistence_verification.producer_verification")
        elif prod_v.get("producer_reported") is not True:
            errors.append(f"{tid}: producer_verification.producer_reported must be True")

        if not isinstance(indep_v, dict):
            errors.append(f"{tid}: missing host_disk_persistence_verification.independent_verification")
        else:
            ind_status = indep_v.get("status")
            ind_verified = indep_v.get("verified")
            checked_path = indep_v.get("checked_fs_path")
            if checked_path != "/workspace/final_state.txt":
                errors.append(
                    f"{tid}: independent_verification.checked_fs_path must be '/workspace/final_state.txt', got {checked_path!r}"
                )
            if ind_status == "FAILED" or ind_verified is False:
                errors.append(f"{tid}: independent host disk persistence verification failed (status={ind_status!r})")
            if ind_verified is not None and bool(ind_verified) != bool(hd_ver.get("producer_reported")):
                errors.append(
                    f"{tid}: contradictory persistence evidence: producer_reported={hd_ver.get('producer_reported')!r} "
                    f"vs independent_verification.verified={ind_verified!r}"
                )
            if ind_status == "VERIFIED":
                if indep_v.get("trial_id") != tid:
                    errors.append(f"{tid}: VERIFIED independent persistence trial_id mismatch: {indep_v.get('trial_id')!r}")
                if indep_v.get("engine") != engine:
                    errors.append(f"{tid}: VERIFIED independent persistence engine mismatch: {indep_v.get('engine')!r}")
                if ind_verified is not True or indep_v.get("marker_matched") is not True:
                    errors.append(f"{tid}: VERIFIED independent persistence requires verified=True and marker_matched=True")
                d_sha = indep_v.get("disk_sha256")
                i_sha = indep_v.get("input_disk_sha256")
                if not isinstance(d_sha, str) or not HEX64_RE.match(d_sha):
                    errors.append(f"{tid}: VERIFIED independent persistence missing valid 64-hex disk_sha256: {d_sha!r}")
                if not isinstance(i_sha, str) or not HEX64_RE.match(i_sha):
                    errors.append(f"{tid}: VERIFIED independent persistence missing valid 64-hex input_disk_sha256: {i_sha!r}")
                if expected_input_disk_sha256 and i_sha != expected_input_disk_sha256:
                    errors.append(
                        f"{tid}: independent_verification.input_disk_sha256={i_sha!r} != pinned agent_ext4_sha256={expected_input_disk_sha256!r}"
                    )
                if isinstance(d_sha, str) and isinstance(i_sha, str) and d_sha == i_sha:
                    errors.append(f"{tid}: independent_verification disk_sha256 equals input_disk_sha256 (unchanged disk)")
                if indep_v.get("disk_mutated_from_input") is not True:
                    errors.append(
                        f"{tid}: VERIFIED independent persistence requires disk_mutated_from_input=True "
                        f"(cannot verify unchanged input disk)"
                    )
                cmd_val = indep_v.get("command")
                if not isinstance(cmd_val, list) or not cmd_val or not any("debugfs" in str(c) for c in cmd_val):
                    errors.append(f"{tid}: VERIFIED independent persistence missing debugfs command provenance")
                if indep_v.get("exit_code") != 0 or not isinstance(indep_v.get("stdout"), str) or "AGENT_PERSIST_MARKER_OK" not in indep_v.get("stdout", ""):
                    errors.append(f"{tid}: VERIFIED independent persistence missing valid debugfs transcript (exit_code=0 + marker stdout)")
            elif competitive:
                errors.append(
                    f"{tid}: strict competitive qualification requires independent_verification.status == 'VERIFIED' "
                    f"(got {ind_status!r}; cannot pass on unverified/frozen-binary-deleted disk)"
                )

    # Validate executable_binding provenance when present
    exec_bind = trial.get("executable_binding")
    if isinstance(exec_bind, dict) and engine in ("expensive", "expensive_original", "expensive_optimized"):
        if exec_bind.get("binary_sha256") is not None:
            if not isinstance(exec_bind["binary_sha256"], str) or not HEX64_RE.match(exec_bind["binary_sha256"]):
                errors.append(f"{tid}: executable_binding.binary_sha256 invalid: {exec_bind['binary_sha256']!r}")
        if exec_bind.get("instrumentation_commit") is not None:
            if not isinstance(exec_bind["instrumentation_commit"], str) or not HEX40_RE.match(exec_bind["instrumentation_commit"]):
                errors.append(f"{tid}: executable_binding.instrumentation_commit invalid: {exec_bind['instrumentation_commit']!r}")
            if competitive and exec_bind.get("retain_work_disk_env_set") is not True:
                errors.append(f"{tid}: executable_binding.retain_work_disk_env_set must be True for instrumented competitive trial")

    # Validate lifecycle_accounting boundaries if present (required in competitive mode)
    lc = trial.get("lifecycle_accounting")
    if competitive and not isinstance(lc, dict):
        errors.append(f"{tid}: competitive COMPLETED trial missing lifecycle_accounting scope breakdown")
    elif isinstance(lc, dict):
        for req_scope in (
            "outer_preparation_and_clone",
            "producer_subprocess_tree",
            "outer_independent_verification",
            "outer_teardown_and_cleanup",
        ):
            if not isinstance(lc.get(req_scope), dict):
                errors.append(f"{tid}: lifecycle_accounting missing scope '{req_scope}'")
        if lc.get("composite_cost_usd") is not None:
            errors.append(f"{tid}: lifecycle_accounting.composite_cost_usd must be null")
        pst = lc.get("producer_subprocess_tree")
        if isinstance(pst, dict) and pst.get("memory_peak_is_residency_time") is True:
            errors.append(f"{tid}: lifecycle_accounting.producer_subprocess_tree.memory_peak_is_residency_time must be False")
        comp = lc.get("accounting_completeness")
        if isinstance(comp, dict) and comp.get("all_scopes_complete") is True:
            # Verify no scope actually has null/unavailable measurements
            for sname in (
                "outer_preparation_and_clone",
                "producer_subprocess_tree",
                "outer_independent_verification",
                "outer_teardown_and_cleanup",
            ):
                sobj = lc.get(sname)
                if isinstance(sobj, dict):
                    for fkey in ("wall_ms", "cpu_ms", "io_read_bytes", "io_write_bytes"):
                        if sobj.get(fkey) is None:
                            errors.append(
                                f"{tid}: lifecycle_accounting claims all_scopes_complete=True but {sname}.{fkey} is null/unavailable"
                            )
                            break


def _validate_placement_and_cleanup(
    trial: dict[str, Any],
    tid: str,
    errors: list[str],
    competitive: bool,
) -> None:
    if not competitive:
        return
    pl = trial.get("placement")
    if not isinstance(pl, dict):
        errors.append(f"{tid}: competitive COMPLETED trial missing placement receipt")
    else:
        if pl.get("placed") is not True:
            errors.append(f"{tid}: placement.placed must be True, got {pl.get('placed')!r}")
        if pl.get("in_cgroup_procs") is not True:
            errors.append(f"{tid}: placement.in_cgroup_procs must be True, got {pl.get('in_cgroup_procs')!r}")
        if pl.get("proc_cgroup_match") is not True:
            errors.append(f"{tid}: placement.proc_cgroup_match must be True, got {pl.get('proc_cgroup_match')!r}")
        if pl.get("method") in (None, "", "no_cgroup", "popen_failed", "exception"):
            errors.append(f"{tid}: placement.method invalid for competitive trial: {pl.get('method')!r}")
        if pl.get("final_errno") is not None:
            errors.append(f"{tid}: placement.final_errno must be null on COMPLETED trial, got {pl.get('final_errno')!r}")

    cl = trial.get("cleanup")
    if not isinstance(cl, dict):
        errors.append(f"{tid}: competitive COMPLETED trial missing cleanup receipt")
    else:
        if cl.get("cleanup_confirmed") is not True:
            errors.append(f"{tid}: cleanup.cleanup_confirmed must be True, got {cl.get('cleanup_confirmed')!r}")
        if cl.get("process_group_empty") is not True:
            errors.append(f"{tid}: cleanup.process_group_empty must be True, got {cl.get('process_group_empty')!r}")
        if cl.get("remaining_pids") != []:
            errors.append(f"{tid}: cleanup.remaining_pids must be [] (never null or non-empty), got {cl.get('remaining_pids')!r}")
        if cl.get("cgroup_read_error") is not None:
            errors.append(f"{tid}: cleanup.cgroup_read_error must be null, got {cl.get('cgroup_read_error')!r}")
        if not cl.get("cleanup_method"):
            errors.append(f"{tid}: cleanup.cleanup_method must be non-empty")


def _validate_signal_classification(trial: dict[str, Any], tid: str, errors: list[str]) -> None:
    status = trial.get("status")
    rc = trial.get("exit_code")
    acct = trial.get("accounting") or {}
    mem_events = acct.get("cgroup_memory_events")

    if status == "OOM_KILLED":
        if not isinstance(mem_events, dict):
            errors.append(f"{tid}: OOM_KILLED requires cgroup_memory_events evidence")
        else:
            oom_kill = mem_events.get("oom_kill", 0)
            oom = mem_events.get("oom", 0)
            if not ((isinstance(oom_kill, int) and oom_kill > 0) or (isinstance(oom, int) and oom > 0)):
                errors.append(
                    f"{tid}: OOM_KILLED requires cgroup memory.events oom_kill > 0 or oom > 0, got {mem_events!r}"
                )
    elif status == "UNKNOWN_SIGNAL_TERMINATION" and rc in (-9, 137) and isinstance(mem_events, dict):
        if (mem_events.get("oom_kill", 0) or 0) > 0 or (mem_events.get("oom", 0) or 0) > 0:
            errors.append(
                f"{tid}: SIGKILL with cgroup OOM event ({mem_events!r}) should be classified OOM_KILLED"
            )


def _median_or_none(values: list[float]) -> float | None:
    return round(statistics.median(values), 3) if values else None


def validate_bundle(
    bundle: dict[str, Any],
    competitive: bool = True,
    *,
    stage1_qualification: bool = False,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(bundle, dict):
        return {"valid": False, "competitive": competitive, "verdict": "REJECTED", "errors": ["bundle must be JSON object"], "warnings": [], "summary": {}}

    strict = bool(competitive or stage1_qualification)
    if competitive and stage1_qualification:
        errors.append("cannot combine primary --competitive with --stage1-qualification")

    if bundle.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION!r}, got {bundle.get('schema_version')!r}")

    if strict and bundle.get("diagnostic_mode") is True:
        errors.append(
            "diagnostic_mode bundle cannot pass strict competitive/stage1 qualification "
            "(keep diagnostic attribution sampling isolated from primary timing cohort)"
        )
    if strict and bundle.get("diagnostic_memory_stat_interval_ms") is not None:
        errors.append(
            "diagnostic_memory_stat_interval_ms must be null in primary competitive/stage1 qualification"
        )

    _validate_pinned_identities(bundle, errors, competitive=strict)

    declared_pairs = bundle.get("declared_pairs")
    declared_trials = bundle.get("declared_trials")
    if not _is_nonneg_int(declared_pairs) or declared_pairs <= 0:
        errors.append(f"declared_pairs must be positive int, got {declared_pairs!r}")
    if not _is_nonneg_int(declared_trials) or declared_trials != (declared_pairs or 0) * 2:
        errors.append(f"declared_trials must equal declared_pairs * 2, got {declared_trials!r}")

    req_pairs = REQUIRED_PAIRS_STAGE1 if stage1_qualification else REQUIRED_PAIRS_COMPETITIVE
    req_trials = REQUIRED_TRIALS_STAGE1 if stage1_qualification else REQUIRED_TRIALS_COMPETITIVE
    mode_label = "stage1 qualification" if stage1_qualification else "competitive mode"

    if strict:
        if declared_pairs != req_pairs:
            errors.append(
                f"{mode_label} independently requires declared_pairs == {req_pairs}, "
                f"got {declared_pairs!r}"
            )
        if declared_trials != req_trials:
            errors.append(
                f"{mode_label} independently requires declared_trials == {req_trials}, "
                f"got {declared_trials!r}"
            )

    trials = bundle.get("trials")
    if not isinstance(trials, list):
        errors.append("bundle.trials must be a list")
        trials = []

    if _is_nonneg_int(declared_trials) and len(trials) != declared_trials:
        errors.append(f"len(trials)={len(trials)} does not match declared_trials={declared_trials}")
    if strict and len(trials) != req_trials:
        errors.append(f"{mode_label} requires exactly {req_trials} trials, got {len(trials)}")

    # Equal resource contract check across engines
    rc_cfg = bundle.get("resource_contract")
    if not isinstance(rc_cfg, dict) or rc_cfg.get("vcpus") != 1 or rc_cfg.get("memory_mib") != 256:
        errors.append(f"resource_contract must pin vcpus=1 and memory_mib=256, got {rc_cfg!r}")

    # Track per-pair structure & status counts
    pairs_seen: dict[int, list[dict[str, Any]]] = {}
    status_counts: dict[str, int] = {}
    engine_counts: dict[str, dict[str, int]] = {e: {} for e in REQUIRED_ENGINES}

    for idx, trial in enumerate(trials):
        if not isinstance(trial, dict):
            errors.append(f"trials[{idx}] must be an object")
            continue
        tid = str(trial.get("trial_id") or f"trial[{idx}]")
        engine = trial.get("engine")
        status = trial.get("status")
        pair_index = trial.get("pair_index")

        if engine not in REQUIRED_ENGINES:
            errors.append(f"{tid}: unsupported engine {engine!r}")
            continue
        if status not in ALLOWED_STATUSES:
            errors.append(f"{tid}: invalid status {status!r}")
            continue
        if not isinstance(pair_index, int) or pair_index < 1:
            errors.append(f"{tid}: invalid pair_index {pair_index!r}")
            continue

        pairs_seen.setdefault(pair_index, []).append(trial)
        status_counts[status] = status_counts.get(status, 0) + 1
        engine_counts[engine][status] = engine_counts[engine].get(status, 0) + 1

        if trial.get("vcpus") != 1 or trial.get("memory_mib") != 256:
            errors.append(f"{tid}: unequal resource config vcpus={trial.get('vcpus')} memory_mib={trial.get('memory_mib')}")

        _validate_signal_classification(trial, tid, errors)

        if status == "COMPLETED":
            _validate_cgroup_and_accounting(trial, tid, errors, competitive=strict)
            _validate_placement_and_cleanup(trial, tid, errors, competitive=strict)
            _validate_timing(trial, tid, errors)
            _validate_verification(trial, tid, errors, competitive=strict, expected_input_disk_sha256=(bundle.get('pinned_identities') or {}).get('agent_ext4_sha256'))
            ident = bundle.get("pinned_identities") or {}
            exec_bind = trial.get("executable_binding")
            if engine == "expensive" and isinstance(exec_bind, dict):
                if ident.get("expensive_binary_sha256") and exec_bind.get("binary_sha256") != ident.get("expensive_binary_sha256"):
                    errors.append(
                        f"{tid}: executable_binding.binary_sha256={exec_bind.get('binary_sha256')!r} "
                        f"!= pinned {ident.get('expensive_binary_sha256')!r}"
                    )
                if ident.get("expensive_instrumentation_commit") and exec_bind.get("instrumentation_commit") != ident.get("expensive_instrumentation_commit"):
                    errors.append(
                        f"{tid}: executable_binding.instrumentation_commit={exec_bind.get('instrumentation_commit')!r} "
                        f"!= pinned {ident.get('expensive_instrumentation_commit')!r}"
                    )
        elif status == "INCOMPLETE_HOLD":
            if strict:
                errors.append(f"{tid}: trial marked INCOMPLETE_HOLD ({trial.get('failure_reason')})")
        elif status == "UNATTEMPTED":
            if strict:
                errors.append(f"{tid}: trial is UNATTEMPTED (incomplete schedule)")
        else:
            if not trial.get("failure_reason"):
                errors.append(f"{tid}: non-COMPLETED trial ({status}) must record failure_reason")

    # Verify matched interleaved AB/BA pairing
    expected_pair_count = req_pairs if strict else (declared_pairs if isinstance(declared_pairs, int) else len(pairs_seen))
    for p in range(1, expected_pair_count + 1):
        ptrials = pairs_seen.get(p, [])
        if len(ptrials) != 2:
            errors.append(f"pair {p}: expected 2 matched trials, got {len(ptrials)}")
            continue
        engines_in_pair = [t.get("engine") for t in ptrials]
        expected_order = ["expensive", "firecracker"] if (p % 2 == 1) else ["firecracker", "expensive"]
        if engines_in_pair != expected_order:
            errors.append(f"pair {p}: expected interleaved order {expected_order}, got {engines_in_pair}")

    # Compute paired comparison statistics ONLY on pairs where BOTH arms COMPLETED
    matched_completed_pairs = 0
    metrics: dict[str, dict[str, list[float]]] = {
        e: {
            "useful_work_wall_ms": [],
            "lifecycle_overhead_wall_ms": [],
            "producer_total_wall_ms": [],
            "disk_clone_ms": [],
            "trial_host_cpu_ms": [],
            "cgroup_memory_peak_bytes": [],
            "trial_io_read_bytes": [],
            "trial_io_write_bytes": [],
        }
        for e in REQUIRED_ENGINES
    }
    for p, ptrials in sorted(pairs_seen.items()):
        if len(ptrials) == 2 and all(t.get("status") == "COMPLETED" for t in ptrials):
            matched_completed_pairs += 1
            for t in ptrials:
                eng = t["engine"]
                tm = t.get("timing") or {}
                ac = t.get("accounting") or {}
                for k in ("useful_work_wall_ms", "lifecycle_overhead_wall_ms", "producer_total_wall_ms", "disk_clone_ms"):
                    if _is_finite_nonneg(tm.get(k)):
                        metrics[eng][k].append(float(tm[k]))
                for k in ("trial_host_cpu_ms", "cgroup_memory_peak_bytes", "trial_io_read_bytes", "trial_io_write_bytes"):
                    if _is_finite_nonneg(ac.get(k)):
                        metrics[eng][k].append(float(ac[k]))

    if strict and matched_completed_pairs == 0:
        errors.append(f"{mode_label} has 0 matched completed pairs")

    if bundle.get("session_status") == "FINISHED" and (bundle.get("cleanup_hold_reason") or status_counts.get("INCOMPLETE_HOLD", 0) > 0):
        errors.append("bundle.session_status cannot be FINISHED when cleanup_hold_reason or INCOMPLETE_HOLD trials exist")
    has_incomplete_hold = status_counts.get("INCOMPLETE_HOLD", 0) > 0 or bundle.get("session_status") == "INCOMPLETE_HOLD"
    valid = len(errors) == 0
    if valid:
        if stage1_qualification:
            verdict = "STAGE1_INTEGRATION_QUALIFIED"
        elif competitive:
            verdict = "QUALIFIED_COMPETITIVE_VALID"
        else:
            verdict = "SCHEMA_VALID_NONCOMPETITIVE"
    elif has_incomplete_hold:
        verdict = "INCOMPLETE_HOLD"
    else:
        verdict = "REJECTED"

    summary = {
        "schema_version": SCHEMA_VERSION,
        "declared_pairs": declared_pairs,
        "declared_trials": declared_trials,
        "observed_trials": len(trials),
        "matched_completed_pairs": matched_completed_pairs,
        "status_counts": status_counts,
        "engine_status_counts": engine_counts,
        "medians_completed_pairs": {
            eng: {k: _median_or_none(v) for k, v in m.items()}
            for eng, m in metrics.items()
        },
    }

    return {
        "valid": valid,
        "competitive": competitive,
        "verdict": verdict,
        "errors": errors,
        "warnings": warnings,
        "summary": summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Frontier XI calc-repo-build-test-v1 paired results.")
    parser.add_argument("bundle_path", type=Path, help="Path to bundle.json")
    parser.add_argument(
        "--competitive",
        action="store_true",
        help="Enforce strict competitive qualification gates (15 pairs, 0 UNATTEMPTED, complete cgroup v2 counters).",
    )
    parser.add_argument(
        "--stage1-qualification",
        action="store_true",
        help="Enforce all strict qualification gates on Stage 1 (1 pair = 2 trials) integration gate.",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write validation JSON report.")
    args = parser.parse_args(argv)

    data = json.loads(args.bundle_path.read_text(encoding="utf-8"))
    report = validate_bundle(
        data,
        competitive=args.competitive,
        stage1_qualification=args.stage1_qualification,
    )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
