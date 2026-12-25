#!/usr/bin/env python3
"""Frontier XI paired interleaved calc-repo-build-test-v1 benchmark runner (v2).

Corrective gates enforced:
  1. Complete cgroup v2 accounting (cpu, memory, io verified in parent subtree_control
     and child cgroup.controllers before execution). Zero RSS-to-cgroup substitution,
     zero fallback for unavailable I/O; missing accounting => INCOMPLETE_HOLD.
  2. Whole-trial cgroup CPU/I/O kept strictly separate from unmeasured per-phase
     useful-work counters (UNMEASURED_FROZEN_BINARY). Producer phase disjointness
     and step-to-phase alignment verified; disk_clone_ms timed separately per arm.
  3. Exact per-engine guest PATH/toolchain/persistence provenance (never injecting
     assumed guest_path for Expensive) and distinct tracking of expected initial
     test failure (FAIL pow(3,4)=3, TESTS_FAIL:1, EXIT=1) vs harness failure.
  4. Pre-execution schedule.json + initial UNATTEMPTED bundle.json check-in,
     atomic incremental checkpointing after every trial, and accurate SIGKILL
     classification via cgroup v2 memory.events (OOM_KILLED vs UNKNOWN_SIGNAL_TERMINATION).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
F7_DIR = REPO_ROOT / "frontier7-c9398b3f"
for p in (SCRIPT_DIR, F7_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from validator import (  # noqa: E402
    PHASE_SUM_TOLERANCE_MS,
    REQUIRED_CGROUP_CONTROLLERS,
    REQUIRED_TIMING_PHASES,
    SCHEMA_VERSION,
    STEP_PHASE_TOLERANCE_MS,
    STEP_REQUIRED_MARKERS,
    STEP_TO_PHASE_FIELD,
    validate_bundle,
)

DEFAULT_PAIRS = 15
DEFAULT_TRIAL_TIMEOUT_S = 180
DEFAULT_CGROUP_PARENT = Path("/sys/fs/cgroup/frontier11")
EXPECTED_REPO_TAR_SHA256 = "cae30af3c43682231e26730a1f99ff5158e34ee07c3cc1468886e1373c24c693"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def build_schedule(pairs: int) -> list[dict[str, Any]]:
    schedule: list[dict[str, Any]] = []
    trial_seq = 0
    for pair_idx in range(1, pairs + 1):
        order = ("expensive", "firecracker") if (pair_idx % 2 == 1) else ("firecracker", "expensive")
        for pos, engine in enumerate(order, start=1):
            trial_seq += 1
            schedule.append(
                {
                    "trial_id": f"pair_{pair_idx:02d}_{engine}_trial_{trial_seq:02d}",
                    "pair_index": pair_idx,
                    "position_in_pair": pos,
                    "pair_pattern": "AB" if pair_idx % 2 == 1 else "BA",
                    "engine": engine,
                    "vcpus": 1,
                    "memory_mib": 256,
                }
            )
    return schedule


def _read_tokens(path: Path) -> list[str] | None:
    try:
        return sorted(path.read_text(encoding="utf-8").strip().split())
    except OSError:
        return None


def verify_cgroup_parent(parent_dir: Path) -> dict[str, Any]:
    parent_ctrl = _read_tokens(parent_dir / "cgroup.controllers")
    parent_sub = _read_tokens(parent_dir / "cgroup.subtree_control")

    # Attempt to enable missing controllers on parent if writable
    if parent_ctrl is not None and parent_sub is not None:
        missing_in_sub = [c for c in REQUIRED_CGROUP_CONTROLLERS if c in parent_ctrl and c not in parent_sub]
        if missing_in_sub:
            try:
                (parent_dir / "cgroup.subtree_control").write_text(
                    " ".join(f"+{c}" for c in missing_in_sub) + "\n",
                    encoding="utf-8",
                )
                parent_sub = _read_tokens(parent_dir / "cgroup.subtree_control")
            except OSError:
                pass

    missing = [
        c for c in REQUIRED_CGROUP_CONTROLLERS
        if not (parent_ctrl and c in parent_ctrl and parent_sub and c in parent_sub)
    ]
    return {
        "parent_path": str(parent_dir),
        "parent_controllers": parent_ctrl or [],
        "parent_subtree_control": parent_sub or [],
        "required_controllers": list(REQUIRED_CGROUP_CONTROLLERS),
        "parent_verified": len(missing) == 0,
        "missing_controllers": missing,
    }


def prepare_trial_cgroup(parent_dir: Path, trial_id: str) -> dict[str, Any]:
    parent_info = verify_cgroup_parent(parent_dir)
    child_dir = parent_dir / trial_id
    child_ctrl: list[str] = []
    child_verified = False

    if parent_info["parent_verified"]:
        try:
            child_dir.mkdir(parents=True, exist_ok=True)
            tokens = _read_tokens(child_dir / "cgroup.controllers")
            child_ctrl = tokens or []
            child_verified = all(c in child_ctrl for c in REQUIRED_CGROUP_CONTROLLERS)
        except OSError:
            child_verified = False

    missing = sorted(
        set(parent_info["missing_controllers"])
        | {c for c in REQUIRED_CGROUP_CONTROLLERS if c not in child_ctrl}
    )
    return {
        "parent_path": str(parent_dir),
        "parent_controllers": parent_info["parent_controllers"],
        "parent_subtree_control": parent_info["parent_subtree_control"],
        "child_path": str(child_dir),
        "child_controllers": child_ctrl,
        "required_controllers": list(REQUIRED_CGROUP_CONTROLLERS),
        "parent_verified": parent_info["parent_verified"],
        "child_verified": child_verified,
        "verified": bool(parent_info["parent_verified"] and child_verified),
        "missing_controllers": missing,
    }


def parse_cpu_stat(text: str) -> dict[str, float | None] | None:
    vals: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].isdigit():
            vals[parts[0]] = int(parts[1])
    if "usage_usec" not in vals:
        return None
    return {
        "trial_host_cpu_ms": round(vals["usage_usec"] / 1000.0, 3),
        "trial_cpu_user_ms": round(vals["user_usec"] / 1000.0, 3) if "user_usec" in vals else None,
        "trial_cpu_sys_ms": round(vals["system_usec"] / 1000.0, 3) if "system_usec" in vals else None,
    }


def parse_io_stat(text: str) -> tuple[int, int]:
    rbytes = 0
    wbytes = 0
    for line in text.splitlines():
        for tok in line.strip().split():
            if tok.startswith("rbytes="):
                val = tok.split("=", 1)[1]
                if val.isdigit():
                    rbytes += int(val)
            elif tok.startswith("wbytes="):
                val = tok.split("=", 1)[1]
                if val.isdigit():
                    wbytes += int(val)
    return rbytes, wbytes


def parse_memory_events(text: str) -> dict[str, int]:
    events: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].isdigit():
            events[parts[0]] = int(parts[1])
    return {
        "oom": events.get("oom", 0),
        "oom_kill": events.get("oom_kill", 0),
    }


def read_cgroup_v2_counters(child_dir: Path, cg_ver: dict[str, Any]) -> dict[str, Any]:
    """Read cgroup v2 cpu.stat, memory.peak, io.stat, and memory.events.

    Never substitutes RSS for memory.peak and never substitutes 0 for missing/unverified I/O.
    """
    verified = bool(cg_ver.get("verified"))
    controllers = list(cg_ver.get("child_controllers") or [])

    cpu_data: dict[str, float | None] | None = None
    mem_peak: int | None = None
    io_read: int | None = None
    io_write: int | None = None
    mem_events: dict[str, int] | None = None
    missing_fields: list[str] = []

    if verified and "cpu" in controllers:
        try:
            cpu_data = parse_cpu_stat((child_dir / "cpu.stat").read_text(encoding="utf-8"))
        except OSError:
            cpu_data = None
    if cpu_data is None:
        missing_fields.append("cpu.stat")

    if verified and "memory" in controllers:
        try:
            raw_peak = (child_dir / "memory.peak").read_text(encoding="utf-8").strip()
            if raw_peak.isdigit() and int(raw_peak) > 0:
                mem_peak = int(raw_peak)
        except OSError:
            mem_peak = None
        try:
            mem_events = parse_memory_events((child_dir / "memory.events").read_text(encoding="utf-8"))
        except OSError:
            mem_events = None
    if mem_peak is None:
        missing_fields.append("memory.peak")

    if verified and "io" in controllers:
        try:
            io_text = (child_dir / "io.stat").read_text(encoding="utf-8")
            io_read, io_write = parse_io_stat(io_text)
        except OSError:
            io_read, io_write = None, None
    if io_read is None or io_write is None:
        missing_fields.append("io.stat")

    accounting_complete = (
        verified
        and cpu_data is not None
        and mem_peak is not None
        and io_read is not None
        and io_write is not None
    )

    return {
        "scope": "whole_trial",
        "source": "cgroup_v2" if verified else "unavailable",
        "cgroup_v2_verified": verified,
        "controllers_verified": controllers if verified else [],
        "accounting_complete": accounting_complete,
        "cgroup_substituted": False,
        "missing_fields": missing_fields,
        "trial_host_cpu_ms": cpu_data["trial_host_cpu_ms"] if cpu_data else None,
        "trial_cpu_user_ms": cpu_data["trial_cpu_user_ms"] if cpu_data else None,
        "trial_cpu_sys_ms": cpu_data["trial_cpu_sys_ms"] if cpu_data else None,
        "cgroup_memory_peak_bytes": mem_peak,
        "trial_io_read_bytes": io_read,
        "trial_io_write_bytes": io_write,
        "cgroup_memory_events": mem_events,
    }


def classify_termination(exit_code: int | None, timed_out: bool, mem_events: dict[str, int] | None) -> tuple[str, str]:
    if timed_out:
        return "TIMEOUT", "trial exceeded per-trial timeout"
    if exit_code in (-9, 137):
        if isinstance(mem_events, dict) and (mem_events.get("oom_kill", 0) > 0 or mem_events.get("oom", 0) > 0):
            return (
                "OOM_KILLED",
                f"SIGKILL (rc={exit_code}) corroborated by cgroup memory.events "
                f"(oom_kill={mem_events.get('oom_kill', 0)}, oom={mem_events.get('oom', 0)})",
            )
        return (
            "UNKNOWN_SIGNAL_TERMINATION",
            f"SIGKILL (rc={exit_code}) without cgroup OOM event (memory.events={mem_events!r})",
        )
    if isinstance(exit_code, int) and exit_code < 0:
        return "UNKNOWN_SIGNAL_TERMINATION", f"terminated by signal {-exit_code} (rc={exit_code})"
    return "FAILED", f"non-zero exit code {exit_code}"


def map_raw_producer_to_trial(
    schedule_item: dict[str, Any],
    raw: dict[str, Any] | None,
    *,
    exit_code: int | None,
    timed_out: bool,
    disk_clone_ms: float,
    runner_subprocess_wall_ms: float,
    cgroup_verification: dict[str, Any],
    cgroup_counters: dict[str, Any],
    competitive: bool,
    runner_post_trial_debugfs_verified: bool | None = None,
) -> dict[str, Any]:
    """Map raw producer JSON (coding_agent_eval or Firecracker v3) into strict v2 trial record."""
    engine = schedule_item["engine"]
    base: dict[str, Any] = {
        "trial_id": schedule_item["trial_id"],
        "pair_index": schedule_item["pair_index"],
        "position_in_pair": schedule_item["position_in_pair"],
        "pair_pattern": schedule_item["pair_pattern"],
        "engine": engine,
        "vcpus": 1,
        "memory_mib": 256,
        "recorded_at_utc": utc_now_iso(),
        "exit_code": exit_code,
        "cgroup_verification": cgroup_verification,
        "accounting": {
            **cgroup_counters,
            "producer_reported_peak_rss_kib": raw.get("peak_rss_kib") if isinstance(raw, dict) else None,
            "producer_reported_cpu_user_ms": raw.get("cpu_user_ms") if isinstance(raw, dict) else None,
            "producer_reported_cpu_sys_ms": raw.get("cpu_sys_ms") if isinstance(raw, dict) else None,
        },
        "phase_accounting": {
            "useful_work_cpu_ms": None,
            "useful_work_io_read_bytes": None,
            "useful_work_io_write_bytes": None,
            "status": "UNMEASURED_FROZEN_BINARY",
            "note": (
                "Whole-trial cgroup v2 CPU/I/O counters are never relabeled as phase-specific "
                "useful-work counters for frozen binaries."
            ),
        },
    }

    if timed_out or exit_code != 0 or not isinstance(raw, dict):
        status, reason = classify_termination(exit_code, timed_out, cgroup_counters.get("cgroup_memory_events"))
        if exit_code == 0 and not isinstance(raw, dict):
            status, reason = "FAILED", "producer exited 0 without valid JSON payload"
        base.update(
            {
                "status": status,
                "failure_reason": reason,
                "timing": {
                    "disk_clone_ms": round(disk_clone_ms, 3),
                    "runner_subprocess_wall_ms": round(runner_subprocess_wall_ms, 3),
                },
                "steps": raw.get("steps", []) if isinstance(raw, dict) else [],
                "verification": {
                    "expected_initial_test_failure_observed": False,
                    "harness_failure": True,
                    "all_five_steps_verified": False,
                    "host_disk_persisted": False,
                },
            }
        )
        return base

    timing: dict[str, Any] = {
        "disk_clone_ms": round(disk_clone_ms, 3),
        "runner_subprocess_wall_ms": round(runner_subprocess_wall_ms, 3),
        "producer_total_wall_ms": raw.get("total_wall_ms"),
    }
    missing_timing: list[str] = []
    for phase in REQUIRED_TIMING_PHASES:
        val = raw.get(phase)
        timing[phase] = val
        if not isinstance(val, (int, float)) or isinstance(val, bool) or val < 0:
            missing_timing.append(phase)

    phase_overlap_reason: str | None = None
    if not missing_timing and isinstance(timing["producer_total_wall_ms"], (int, float)):
        useful = (
            float(timing["extract_ms"])
            + float(timing["compile_and_initial_test_ms"])
            + float(timing["edit_recompile_and_verify_ms"])
            + float(timing["restore_to_first_cmd_ms"])
            + float(timing["followup_verify_ms"])
        )
        overhead = (
            float(timing["provision_to_ready_ms"])
            + float(timing["snapshot_create_ms"])
            + float(timing["restore_ms"])
            + float(timing["destroy_ms"])
        )
        total_phases = useful + overhead + float(timing["simulated_model_idle_ms"])
        timing["useful_work_wall_ms"] = round(useful, 3)
        timing["lifecycle_overhead_wall_ms"] = round(overhead, 3)
        timing["sum_disjoint_phases_ms"] = round(total_phases, 3)
        timing["unaccounted_producer_wall_ms"] = round(float(timing["producer_total_wall_ms"]) - total_phases, 3)
        if total_phases > float(timing["producer_total_wall_ms"]) + PHASE_SUM_TOLERANCE_MS:
            phase_overlap_reason = (
                f"sum_disjoint_phases_ms={total_phases:.3f}ms exceeds "
                f"producer_total_wall_ms={float(timing['producer_total_wall_ms']):.3f}ms"
            )

    steps = raw.get("steps") or []
    step_by_name = {s.get("step"): s for s in steps if isinstance(s, dict)}

    if phase_overlap_reason is None and not missing_timing:
        for step_name, phase_field in STEP_TO_PHASE_FIELD.items():
            s = step_by_name.get(step_name)
            if s and isinstance(s.get("elapsed_ms"), (int, float)):
                if abs(float(s["elapsed_ms"]) - float(timing[phase_field])) > STEP_PHASE_TOLERANCE_MS:
                    phase_overlap_reason = (
                        f"step '{step_name}' elapsed_ms={float(s['elapsed_ms']):.3f}ms != "
                        f"{phase_field}={float(timing[phase_field]):.3f}ms"
                    )
                    break

    output_errors: list[str] = []
    expected_initial_fail_ok = False
    for step_name, markers in STEP_REQUIRED_MARKERS.items():
        s = step_by_name.get(step_name)
        if not s:
            output_errors.append(f"missing step {step_name}")
            continue
        out = str(s.get("output", ""))
        step_ok = s.get("ok") is True and all(m in out for m in markers)
        if step_name == "compile_and_initial_test":
            expected_initial_fail_ok = step_ok
        if not step_ok:
            output_errors.append(f"step {step_name} failed marker check")

    host_disk_persisted = bool(raw.get("host_disk_persisted"))
    if not host_disk_persisted:
        output_errors.append("host_disk_persisted is False")

    if engine == "firecracker":
        observed_gp = raw.get("guest_path")
        gp_verification = {
            "mode": "observed_guest_preflight",
            "guest_path": observed_gp,
            "fixture_preflight_ok": raw.get("fixture_preflight_ok"),
            "compiler_invoked": "/usr/bin/gcc",
        }
        if observed_gp != "/usr/bin:/bin" or raw.get("fixture_preflight_ok") is not True:
            output_errors.append("firecracker guest PATH/linker preflight not verified")
        hd_verification = {
            "method": "debugfs_cat_final_state_txt",
            "producer_reported": host_disk_persisted,
            "runner_post_trial_debugfs_verified": runner_post_trial_debugfs_verified,
        }
    else:
        observed_gp = raw.get("guest_path")
        gp_verification = {
            "mode": "observed_guest_preflight" if observed_gp is not None else "frozen_binary_explicit_gcc_path",
            "guest_path": observed_gp,
            "fixture_preflight_ok": raw.get("fixture_preflight_ok"),
            "compiler_invoked": "/usr/bin/gcc",
        }
        hd_verification = {
            "method": "frozen_binary_work_disk_byte_scan",
            "producer_reported": host_disk_persisted,
            "runner_post_trial_debugfs_verified": None,
        }

    failure_reason: str | None = None
    if competitive and not cgroup_counters.get("accounting_complete"):
        status = "INCOMPLETE_HOLD"
        failure_reason = (
            "MISSING_CGROUP_V2_ACCOUNTING: missing="
            + ",".join(cgroup_counters.get("missing_fields") or ["cgroup_v2"])
        )
    elif missing_timing or phase_overlap_reason is not None:
        status = "PHASE_OVERLAP_ERROR"
        failure_reason = phase_overlap_reason or f"missing timing fields: {missing_timing}"
    elif output_errors:
        status = "OUTPUT_MISMATCH"
        failure_reason = "; ".join(output_errors)
    else:
        status = "COMPLETED"

    base.update(
        {
            "status": status,
            "failure_reason": failure_reason,
            "timing": timing,
            "steps": steps,
            "verification": {
                "expected_initial_test_failure_observed": expected_initial_fail_ok,
                "harness_failure": status != "COMPLETED",
                "all_five_steps_verified": len(output_errors) == 0,
                "host_disk_persisted": host_disk_persisted,
                "guest_path_observed": observed_gp,
                "guest_path_verification": gp_verification,
                "host_disk_persistence_verification": hd_verification,
            },
        }
    )
    return base


def _make_unattempted_trial(item: dict[str, Any]) -> dict[str, Any]:
    return {
        **item,
        "status": "UNATTEMPTED",
        "failure_reason": None,
        "recorded_at_utc": None,
        "exit_code": None,
        "cgroup_verification": None,
        "accounting": None,
        "phase_accounting": {
            "useful_work_cpu_ms": None,
            "useful_work_io_read_bytes": None,
            "useful_work_io_write_bytes": None,
            "status": "UNMEASURED_FROZEN_BINARY",
        },
        "timing": None,
        "steps": [],
        "verification": None,
    }


def _update_checkpoint(
    output_dir: Path,
    bundle: dict[str, Any],
    competitive: bool,
) -> dict[str, Any]:
    trials = bundle["trials"]
    counts: dict[str, int] = {}
    for t in trials:
        st = t["status"]
        counts[st] = counts.get(st, 0) + 1
    bundle["checkpoint_updated_at_utc"] = utc_now_iso()
    bundle["checkpoint_state"] = {
        "completed_trials": counts.get("COMPLETED", 0),
        "unattempted_trials": counts.get("UNATTEMPTED", 0),
        "incomplete_hold_trials": counts.get("INCOMPLETE_HOLD", 0),
        "failed_or_other_trials": sum(
            v for k, v in counts.items() if k not in ("COMPLETED", "UNATTEMPTED", "INCOMPLETE_HOLD")
        ),
        "status_counts": counts,
    }
    atomic_write_json(output_dir / "bundle.json", bundle)
    report = validate_bundle(bundle, competitive=competitive)
    atomic_write_json(output_dir / "summary.json", report)
    return report


def _run_in_cgroup(
    cmd: list[str],
    env: dict[str, str],
    child_cgroup: Path | None,
    timeout_s: int,
) -> tuple[int | None, bool, str, str, float]:
    def _preexec() -> None:
        if child_cgroup is not None:
            (child_cgroup / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="utf-8")

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            preexec_fn=_preexec if child_cgroup is not None else None,
            check=False,
        )
        return proc.returncode, False, proc.stdout, proc.stderr, (time.monotonic() - t0) * 1000.0
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return None, True, out, err, (time.monotonic() - t0) * 1000.0


def _verify_ext4_debugfs(disk_path: Path) -> bool | None:
    debugfs = shutil.which("debugfs")
    if not debugfs or not disk_path.exists():
        return None
    res = subprocess.run(
        [debugfs, "-R", "cat /final_state.txt", str(disk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0 and "AGENT_PERSIST_MARKER_OK" in res.stdout


def run_session(
    *,
    output_dir: Path,
    pairs: int,
    competitive: bool,
    cgroup_parent: Path,
    pinned_identities: dict[str, str],
    agent_ext4: Path,
    expensive_bin: Path | None = None,
    firecracker_script: Path | None = None,
    firecracker_bin: Path | None = None,
    kernel_path: Path | None = None,
    initramfs_path: Path | None = None,
    trial_timeout_s: int = DEFAULT_TRIAL_TIMEOUT_S,
    trial_executor: Callable[[dict[str, Any], Path, dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Execute or checkpoint a paired Frontier XI session.

    Writes schedule.json and initial UNATTEMPTED bundle.json BEFORE any trial runs,
    then checkpoints atomically after every trial.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    schedule = build_schedule(pairs)
    atomic_write_json(
        output_dir / "schedule.json",
        {
            "schema_version": SCHEMA_VERSION,
            "created_at_utc": utc_now_iso(),
            "declared_pairs": pairs,
            "declared_trials": len(schedule),
            "competitive": competitive,
            "trials": schedule,
        },
    )

    bundle: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "session_started_at_utc": utc_now_iso(),
        "session_status": "IN_PROGRESS",
        "competitive": competitive,
        "declared_pairs": pairs,
        "declared_trials": len(schedule),
        "resource_contract": {"vcpus": 1, "memory_mib": 256},
        "pinned_identities": pinned_identities,
        "cgroup_parent_preflight": None,
        "trials": [_make_unattempted_trial(item) for item in schedule],
    }

    # Check in initial UNATTEMPTED bundle before any execution
    _update_checkpoint(output_dir, bundle, competitive=competitive)

    if trial_executor is None:
        parent_preflight = verify_cgroup_parent(cgroup_parent)
        bundle["cgroup_parent_preflight"] = parent_preflight
        if competitive and not parent_preflight["parent_verified"]:
            bundle["session_status"] = "INCOMPLETE_HOLD"
            bundle["preflight_hold_reason"] = (
                "CGROUP_V2_PARENT_UNVERIFIED: missing controllers "
                + ",".join(parent_preflight["missing_controllers"])
            )
            report = _update_checkpoint(output_dir, bundle, competitive=competitive)
            return bundle, report

    for idx, item in enumerate(schedule):
        tid = item["trial_id"]
        if trial_executor is not None:
            trial_record = trial_executor(item, output_dir, bundle)
        else:
            cg_ver = prepare_trial_cgroup(cgroup_parent, tid)
            child_dir = Path(cg_ver["child_path"])
            if competitive and not cg_ver["verified"]:
                trial_record = map_raw_producer_to_trial(
                    item,
                    None,
                    exit_code=None,
                    timed_out=False,
                    disk_clone_ms=0.0,
                    runner_subprocess_wall_ms=0.0,
                    cgroup_verification=cg_ver,
                    cgroup_counters=read_cgroup_v2_counters(child_dir, cg_ver),
                    competitive=competitive,
                )
                trial_record["status"] = "INCOMPLETE_HOLD"
                trial_record["failure_reason"] = (
                    "CGROUP_V2_CHILD_UNVERIFIED: missing=" + ",".join(cg_ver["missing_controllers"])
                )
            else:
                with tempfile.TemporaryDirectory(prefix=f"f11_{tid}_") as tmp_s:
                    tmp_dir = Path(tmp_s)
                    trial_disk = tmp_dir / "work.ext4"
                    fc_report_path = tmp_dir / "fc_report.json"

                    t_clone = time.monotonic()
                    shutil.copyfile(agent_ext4, trial_disk)
                    trial_disk.chmod(0o644)
                    disk_clone_ms = (time.monotonic() - t_clone) * 1000.0

                    env = os.environ.copy()
                    if item["engine"] == "expensive":
                        assert expensive_bin and kernel_path and initramfs_path
                        env["EXPENSIVE_TEST_KERNEL"] = str(kernel_path)
                        env["EXPENSIVE_TEST_INITRAMFS"] = str(initramfs_path)
                        env["EXPENSIVE_AGENT_DISK"] = str(trial_disk)
                        cmd = [str(expensive_bin)]
                    else:
                        assert firecracker_script and firecracker_bin and kernel_path and initramfs_path
                        cmd = [
                            sys.executable,
                            str(firecracker_script),
                            "--firecracker-bin",
                            str(firecracker_bin),
                            "--kernel",
                            str(kernel_path),
                            "--initramfs",
                            str(initramfs_path),
                            "--disk",
                            str(trial_disk),
                            "--output",
                            str(fc_report_path),
                        ]

                    rc, timed_out, stdout, stderr, wall_ms = _run_in_cgroup(
                        cmd,
                        env,
                        child_dir if cg_ver["verified"] else None,
                        trial_timeout_s,
                    )
                    cg_counters = read_cgroup_v2_counters(child_dir, cg_ver)
                    try:
                        child_dir.rmdir()
                    except OSError:
                        pass

                    raw_payload: dict[str, Any] | None = None
                    if item["engine"] == "expensive":
                        if stdout.strip():
                            try:
                                raw_payload = json.loads(stdout)
                            except json.JSONDecodeError:
                                try:
                                    raw_payload = json.loads(stdout.strip().splitlines()[-1])
                                except json.JSONDecodeError:
                                    raw_payload = None
                    else:
                        if fc_report_path.is_file():
                            try:
                                raw_payload = json.loads(fc_report_path.read_text(encoding="utf-8"))
                            except (OSError, json.JSONDecodeError):
                                raw_payload = None

                    atomic_write_json(
                        raw_dir / f"{tid}.json",
                        {
                            "trial_id": tid,
                            "engine": item["engine"],
                            "exit_code": rc,
                            "timed_out": timed_out,
                            "disk_clone_ms": round(disk_clone_ms, 3),
                            "runner_subprocess_wall_ms": round(wall_ms, 3),
                            "cgroup_verification": cg_ver,
                            "cgroup_counters": cg_counters,
                            "raw_producer_json": raw_payload,
                            "stderr": stderr[-4000:],
                        },
                    )

                    post_debugfs = _verify_ext4_debugfs(trial_disk) if item["engine"] == "firecracker" else None
                    trial_record = map_raw_producer_to_trial(
                        item,
                        raw_payload,
                        exit_code=rc,
                        timed_out=timed_out,
                        disk_clone_ms=disk_clone_ms,
                        runner_subprocess_wall_ms=wall_ms,
                        cgroup_verification=cg_ver,
                        cgroup_counters=cg_counters,
                        competitive=competitive,
                        runner_post_trial_debugfs_verified=post_debugfs,
                    )

        bundle["trials"][idx] = trial_record
        _update_checkpoint(output_dir, bundle, competitive=competitive)

    any_hold = any(t["status"] == "INCOMPLETE_HOLD" for t in bundle["trials"])
    bundle["session_status"] = "INCOMPLETE_HOLD" if any_hold else "FINISHED"
    bundle["session_finished_at_utc"] = utc_now_iso()
    report = _update_checkpoint(output_dir, bundle, competitive=competitive)
    return bundle, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Frontier XI paired calc-repo-build-test-v1 benchmark runner (v2).")
    parser.add_argument("--inputs", type=Path, required=True, help="Directory with fetched handoff inputs + agent.ext4")
    parser.add_argument("--assets", type=Path, required=True, help="Directory with fetched vmlinux + firecracker")
    parser.add_argument("--fixture-evidence", type=Path, required=True, help="Directory with fixture-packages.json & fixture.sha256")
    parser.add_argument("--out", type=Path, required=True, help="Output directory for schedule, bundle, summary, and raw trials")
    parser.add_argument("--pairs", type=int, default=DEFAULT_PAIRS)
    parser.add_argument("--competitive", action="store_true", help="Strict competitive mode (cgroup v2 required, no fallback).")
    parser.add_argument("--cgroup-parent", type=Path, default=DEFAULT_CGROUP_PARENT)
    parser.add_argument("--trial-timeout-s", type=int, default=DEFAULT_TRIAL_TIMEOUT_S)
    args = parser.parse_args(argv)

    from handoff import CFG, PERF, checked, unpack  # noqa: E402
    from matched_v2 import unpack_fixture  # noqa: E402

    inp = args.inputs.resolve()
    assets = args.assets.resolve()
    fix_ev = args.fixture_evidence.resolve()
    out = args.out.resolve()

    kernel = assets / "vmlinux"
    checked(kernel, CFG["benchmark_kernel_sha256"])
    firecracker_bin = assets / "firecracker"
    if not firecracker_bin.is_file():
        raise ValueError("missing pinned Firecracker binary")

    perf_dir = inp / "matched-perf"
    if not perf_dir.exists():
        unpack(inp / PERF, perf_dir, "performance")
    expensive_bin = perf_dir / "coding_agent_eval"
    if not expensive_bin.is_file():
        raise ValueError("missing verified coding_agent_eval binary")

    comp_dir = inp / "comparison-v1"
    if not comp_dir.exists():
        _, initramfs, _ = unpack_fixture(inp / CFG["comparison_fixture"], comp_dir)
    else:
        initramfs = comp_dir / "comparison-initramfs-v1.cpio.gz"
        checked(initramfs, CFG["comparison_fixture_payloads"]["comparison-initramfs-v1.cpio.gz"]["sha256"])

    agent_disk = inp / "agent.ext4"
    if not agent_disk.is_file():
        raise ValueError("missing session agent.ext4")
    expected_disk_sha = (fix_ev / "fixture.sha256").read_text(encoding="utf-8").split()[0]
    checked(agent_disk, expected_disk_sha)
    agent_disk.chmod(0o444)

    pkg_meta = json.loads((fix_ev / "fixture-packages.json").read_text(encoding="utf-8"))
    repo_tar_sha = pkg_meta.get("repo_sha256")
    if repo_tar_sha != EXPECTED_REPO_TAR_SHA256:
        raise ValueError(f"repo.tar SHA-256 mismatch: {repo_tar_sha} != {EXPECTED_REPO_TAR_SHA256}")

    fc_script = F7_DIR / "scripts" / "run-coding-agent-firecracker-v3.py"
    if not fc_script.is_file():
        raise ValueError(f"missing Firecracker wrapper: {fc_script}")

    pinned = {
        "expensive_commit": CFG["commit"],
        "firecracker_version": "v1.18.0",
        "kernel_sha256": sha256_file(kernel),
        "initramfs_sha256": sha256_file(initramfs),
        "agent_ext4_sha256": expected_disk_sha,
        "repo_tar_sha256": repo_tar_sha,
    }

    bundle, report = run_session(
        output_dir=out,
        pairs=args.pairs,
        competitive=args.competitive,
        cgroup_parent=args.cgroup_parent,
        pinned_identities=pinned,
        agent_ext4=agent_disk,
        expensive_bin=expensive_bin,
        firecracker_script=fc_script,
        firecracker_bin=firecracker_bin,
        kernel_path=kernel,
        initramfs_path=initramfs,
        trial_timeout_s=args.trial_timeout_s,
    )
    if bundle.get("session_status") == "INCOMPLETE_HOLD":
        return 2
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
