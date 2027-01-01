#!/usr/bin/env python3
"""Frontier XIII.1 runner preserving the Frontier XII v2 evidence contract.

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
import errno
import hashlib
import json
import os
import re
try:
    import resource
except ImportError:  # Windows test hosts do not expose Unix resource accounting.
    resource = None  # type: ignore[assignment]
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
F7_DIR = REPO_ROOT / "frontier7-c9398b3f"
F14_DIR = REPO_ROOT / "frontier14_1"
for p in (SCRIPT_DIR, F7_DIR, F14_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from validator import (  # noqa: E402
    HEX40_RE,
    HEX64_RE,
    PHASE_SUM_TOLERANCE_MS,
    REQUIRED_CGROUP_CONTROLLERS,
    REQUIRED_TIMING_PHASES,
    SCHEMA_VERSION,
    STEP_PHASE_TOLERANCE_MS,
    STEP_REQUIRED_MARKERS,
    STEP_TO_PHASE_FIELD,
    validate_bundle,
)
from runtime import (  # noqa: E402
    HierarchySampler,
    SamplingAccountingError,
    cleanup_hierarchy,
    collect_hierarchical_accounting,
    parse_io_stat_detailed as _runtime_parse_io_stat_detailed,
    prepare_trial_hierarchy,
    sampling_diagnostics,
)
from frontier14_1_cgroup_runner import (  # noqa: E402
    validate_trial_receipt as validate_xiv1_trial_receipt,
)

XIV1_CONTRACT = json.loads((F14_DIR / "benchmark-integration-contract.json").read_text(encoding="utf-8"))

from three_arm_contract import (  # noqa: E402
    ARMS as THREE_ARM_NAMES,
    ARM_IDENTITIES as THREE_ARM_IDENTITIES,

    SCHEMA_VERSION as THREE_ARM_SCHEMA_VERSION,

    configs_for_stage,
    identities_for_stage,
    build_three_arm_schedule,
    trial_window_available,
    validate_schedule,
    validate_three_arm_bundle,
    verify_firecracker_identity,
)

DEFAULT_PAIRS = 15
DEFAULT_TRIAL_TIMEOUT_S = 180
DEFAULT_SESSION_BUDGET_S = 2280  # 38 min inside 45-min job (reserves 7 min for validation + upload)
DEFAULT_UPLOAD_RESERVE_S = 420
DEFAULT_CLEANUP_GRACE_S = 5.0
DEFAULT_PLACEMENT_TIMEOUT_S = 5.0
DEFAULT_PREFLIGHT_TIMEOUT_S = 10.0
DEFAULT_CGROUP_PARENT = Path("/sys/fs/cgroup/frontier13")
EXPECTED_REPO_TAR_SHA256 = "cae30af3c43682231e26730a1f99ff5158e34ee07c3cc1468886e1373c24c693"


def bind_arm_environment(base_env: dict[str, str], arm: str, stage: str) -> dict[str, str]:
    """Strip inherited arm controls, then apply the schedule-bound configuration."""
    env = dict(base_env)
    for name in ("EXPENSIVE_WORK_DISK_COPY_MODE", "EXPENSIVE_PROFILE_PHASE", "EXPENSIVE_RETAIN_WORK_DISK"):
        env.pop(name, None)
    config = configs_for_stage(stage)[arm]
    for name, value in config["environment"].items():
        if value is not None:
            env[name] = value
    return env


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _rusage_self_ms() -> float | None:
    if resource is None:
        return None
    ru = resource.getrusage(resource.RUSAGE_SELF)
    return (ru.ru_utime + ru.ru_stime) * 1000.0


def _rusage_children_ms() -> float | None:
    if resource is None:
        return None
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (ru.ru_utime + ru.ru_stime) * 1000.0


def _checked_delta_ms(start_ms: float | None, end_ms: float | None) -> tuple[float | None, str]:
    """Compute non-negative counter delta without silent clamping or zero substitution."""
    if start_ms is None or end_ms is None:
        return None, "UNAVAILABLE_PLATFORM_RESOURCE_USAGE"
    delta = end_ms - start_ms
    if delta < 0.0:
        return None, "INVALID_NEGATIVE_DELTA"
    return round(delta, 3), "MEASURED"


def _checked_delta_int(start_val: int | None, end_val: int | None) -> tuple[int | None, str]:
    """Compute non-negative integer counter delta without silent clamping."""
    if start_val is None or end_val is None:
        return None, "UNAVAILABLE"
    delta = end_val - start_val
    if delta < 0:
        return None, "INVALID_NEGATIVE_DELTA"
    return delta, "MEASURED"


def _read_proc_self_io() -> tuple[int | None, int | None, str]:
    """Read /proc/self/io read_bytes and write_bytes; return UNAVAILABLE on error."""
    try:
        text = Path("/proc/self/io").read_text(encoding="utf-8")
    except OSError:
        return None, None, "UNAVAILABLE"
    vals: dict[str, int] = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            v = v.strip()
            if v.isdigit():
                vals[k.strip()] = int(v)
    if "read_bytes" in vals and "write_bytes" in vals:
        return vals["read_bytes"], vals["write_bytes"], "PROC_SELF_IO"
    return None, None, "UNAVAILABLE"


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


def parse_io_stat(text: str, *, allow_empty: bool = False) -> tuple[int, int]:
    parsed = _runtime_parse_io_stat_detailed(text, allow_empty=allow_empty)
    return int(parsed["read_bytes"]), int(parsed["write_bytes"])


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

    io_accounting_diagnostics: dict[str, Any] = {
        "scope": "producer_subprocess_tree",
        "path": str(child_dir),
        "io_controller_verified": bool(verified and "io" in controllers),
        "status": "UNAVAILABLE_IO_CONTROLLER" if not (verified and "io" in controllers) else "UNAVAILABLE",
        "raw_io_stat": None,
        "device_ids": [],
        "devices": {},
        "error": None,
    }
    if verified and "io" in controllers:
        try:
            io_text = (child_dir / "io.stat").read_text(encoding="utf-8")
            io_accounting_diagnostics["raw_io_stat"] = io_text
            parsed_io = _runtime_parse_io_stat_detailed(
                io_text,
                io_controller_verified=True,
                allow_empty=True,
            )
            io_read = int(parsed_io["read_bytes"])
            io_write = int(parsed_io["write_bytes"])
            io_accounting_diagnostics.update({
                "status": parsed_io["status"],
                "device_ids": parsed_io["device_ids"],
                "devices": parsed_io["devices"],
            })
        except (OSError, ValueError) as exc:
            io_read, io_write = None, None
            io_accounting_diagnostics.update({
                "status": "UNAVAILABLE_IO_STAT" if isinstance(exc, OSError) else "MALFORMED_OR_INCOMPLETE_IO_STAT",
                "error": f"{type(exc).__name__}: {exc}",
            })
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
        "scope": "producer_subprocess_tree",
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
        "memory_accounting_methodology": "cgroup_v2_memory_peak_bytes_includes_anon_and_page_cache",
        "memory_peak_is_residency_time": False,
        "memory_residency_byte_seconds": None,
        "memory_residency_status": "UNAVAILABLE_NOT_SAMPLED",
        "composite_cost_usd": None,
        "composite_cost_status": "FORBIDDEN_NO_OVERLAPPING_PEAK_PRICING",
        "trial_io_read_bytes": io_read,
        "trial_io_write_bytes": io_write,
        "io_accounting_diagnostics": io_accounting_diagnostics,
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
    independent_persistence_receipt: dict[str, Any] | None = None,
    lifecycle_accounting: dict[str, Any] | None = None,
    end_to_end_trial_wall_ms: float | None = None,
) -> dict[str, Any]:
    """Map raw producer JSON (coding_agent_eval or Firecracker v3) into strict v2 trial record."""
    engine = schedule_item["engine"]
    base: dict[str, Any] = {
        "trial_id": schedule_item["trial_id"],
        "pair_index": schedule_item["pair_index"],
        "position_in_pair": schedule_item["position_in_pair"],
        "pair_pattern": schedule_item["pair_pattern"],
        "triplet_index": schedule_item.get("triplet_index"),
        "arm": schedule_item.get("arm"),
        "engine": engine,
        "config_id": schedule_item.get("config_id"),
        "binary_identity": schedule_item.get("binary_identity"),
        "environment": schedule_item.get("environment"),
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

    e2e_wall = (
        round(end_to_end_trial_wall_ms, 3)
        if end_to_end_trial_wall_ms is not None
        else round(disk_clone_ms + runner_subprocess_wall_ms, 3)
    )
    timing: dict[str, Any] = {
        "disk_clone_ms": round(disk_clone_ms, 3),
        "outer_disk_clone_ms": round(disk_clone_ms, 3),
        "runner_subprocess_wall_ms": round(runner_subprocess_wall_ms, 3),
        "producer_total_wall_ms": raw.get("total_wall_ms"),
        "fixture_preflight_ms": raw.get("fixture_preflight_ms"),
        "end_to_end_trial_wall_ms": e2e_wall,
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
        raw_hdv = raw.get("host_disk_verification") if isinstance(raw.get("host_disk_verification"), dict) else None
        producer_ver = {
            "producer_reported": host_disk_persisted,
            "method": "producer_debugfs_cat_workspace_final_state_txt",
            "checked_fs_path": (raw_hdv.get("checked_fs_path") if raw_hdv else None) or "/workspace/final_state.txt",
            "exit_code": raw_hdv.get("exit_code") if raw_hdv else None,
            "stdout": raw_hdv.get("stdout") if raw_hdv else None,
            "stderr": raw_hdv.get("stderr") if raw_hdv else None,
        }
        if independent_persistence_receipt is not None:
            indep_ver = independent_persistence_receipt
        else:
            indep_ver = {
                "trial_id": schedule_item["trial_id"],
                "engine": engine,
                "status": "UNAVAILABLE",
                "verified": None,
                "method": "independent_debugfs_cat",
                "disk_path_checked": None,
                "disk_sha256": None,
                "input_disk_sha256": None,
                "disk_mutated_from_input": None,
                "checked_fs_path": "/workspace/final_state.txt",
                "command": None,
                "exit_code": None,
                "stdout": None,
                "stderr": None,
                "marker_expected": "AGENT_PERSIST_MARKER_OK",
                "marker_matched": None,
                "elapsed_ms": None,
            }
        hd_verification = {
            "method": "independent_debugfs_cat_workspace_final_state_txt",
            "producer_reported": host_disk_persisted,
            "runner_post_trial_debugfs_verified": indep_ver.get("verified"),
            "producer_verification": producer_ver,
            "independent_verification": indep_ver,
        }
    else:
        observed_gp = raw.get("guest_path")
        gp_verification = {
            "mode": "observed_guest_preflight" if observed_gp is not None else "frozen_binary_explicit_gcc_path",
            "guest_path": observed_gp,
            "fixture_preflight_ok": raw.get("fixture_preflight_ok"),
            "compiler_invoked": "/usr/bin/gcc",
        }
        producer_ver = {
            "producer_reported": host_disk_persisted,
            "method": "producer_reported_work_disk_marker",
            "checked_fs_path": "/workspace/final_state.txt",
            "exit_code": None,
            "stdout": None,
            "stderr": None,
            "limitation": "The producer's internal work disk was not retained for independent host verification.",
        }
        if independent_persistence_receipt is not None:
            indep_ver = independent_persistence_receipt
        else:
            indep_ver = {
                "trial_id": schedule_item["trial_id"],
                "engine": engine,
                "status": "UNAVAILABLE_NO_RETAINED_DISK",
                "verified": None,
                "method": "unavailable_no_retained_work_disk",
                "disk_path_checked": None,
                "disk_sha256": None,
                "input_disk_sha256": None,
                "disk_mutated_from_input": None,
                "checked_fs_path": "/workspace/final_state.txt",
                "command": None,
                "exit_code": None,
                "stdout": None,
                "stderr": None,
                "marker_expected": "AGENT_PERSIST_MARKER_OK",
                "marker_matched": None,
                "elapsed_ms": None,
                "limitation": "No retained work-disk path was configured; independent host debugfs verification was unavailable.",
            }
        hd_verification = {
            "method": (
                "independent_debugfs_cat_workspace_final_state_txt"
                if indep_ver.get("status") == "VERIFIED"
                else "producer_reported_work_disk_marker"
            ),
            "producer_reported": host_disk_persisted,
            "runner_post_trial_debugfs_verified": indep_ver.get("verified"),
            "producer_verification": producer_ver,
            "independent_verification": indep_ver,
        }

    # Check for independent persistence failure or contradiction
    indep_status = hd_verification["independent_verification"].get("status")
    indep_verified = hd_verification["independent_verification"].get("verified")
    if indep_status in ("FAILED", "UNAVAILABLE") or (indep_verified is False):
        output_errors.append(f"independent host disk persistence verification failed (status={indep_status!r})")
    elif indep_verified is not None and bool(indep_verified) != bool(host_disk_persisted):
        output_errors.append(
            f"contradictory persistence evidence: producer_reported={host_disk_persisted} "
            f"vs independent_verified={indep_verified}"
        )
    elif indep_status == "VERIFIED" and hd_verification["independent_verification"].get("disk_mutated_from_input") is False:
        output_errors.append("independent persistence checked an unchanged input disk (disk_mutated_from_input=False)")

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

    if lifecycle_accounting is None:
        lifecycle_accounting = {
            "outer_preparation_and_clone": {
                "scope": "outer_runner_process",
                "wall_ms": round(disk_clone_ms, 3),
                "cpu_ms": None,
                "io_read_bytes": None,
                "io_write_bytes": None,
                "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP",
                "memory_peak_bytes": None,
                "memory_status": "UNAVAILABLE_SHARED_RUNNER_PROCESS",
            },
            "producer_subprocess_tree": {
                "scope": "producer_subprocess_tree_cgroup_v2",
                "wall_ms": round(runner_subprocess_wall_ms, 3),
                "cpu_ms": cgroup_counters.get("trial_host_cpu_ms"),
                "cpu_user_ms": cgroup_counters.get("trial_cpu_user_ms"),
                "cpu_sys_ms": cgroup_counters.get("trial_cpu_sys_ms"),
                "memory_peak_bytes": cgroup_counters.get("cgroup_memory_peak_bytes"),
                "memory_accounting_methodology": cgroup_counters.get(
                    "memory_accounting_methodology",
                    "cgroup_v2_memory_peak_bytes_includes_anon_and_page_cache",
                ),
                "memory_peak_is_residency_time": False,
                "memory_residency_byte_seconds": None,
                "memory_residency_status": "UNAVAILABLE_NOT_SAMPLED",
                "io_read_bytes": cgroup_counters.get("trial_io_read_bytes"),
                "io_write_bytes": cgroup_counters.get("trial_io_write_bytes"),
            },
            "outer_independent_verification": {
                "scope": "outer_runner_debugfs_subprocess",
                "wall_ms": hd_verification["independent_verification"].get("elapsed_ms"),
                "cpu_ms": None,
                "io_read_bytes": None,
                "io_write_bytes": None,
                "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP",
                "status": hd_verification["independent_verification"].get("status"),
            },
            "outer_teardown_and_cleanup": {
                "scope": "outer_runner_process",
                "wall_ms": None,
                "cpu_ms": None,
                "io_read_bytes": None,
                "io_write_bytes": None,
                "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP",
            },
            "accounting_completeness": {
                "all_scopes_complete": False,
                "producer_cgroup_complete": bool(cgroup_counters.get("accounting_complete")),
                "unmeasured_terms": [
                    "useful_work_cpu_ms",
                    "useful_work_io_bytes",
                    "memory_residency_byte_seconds",
                    "outer_preparation_memory_peak_bytes",
                    "outer_independent_verification_io_bytes",
                    "outer_teardown_io_bytes",
                ],
            },
            "composite_cost_usd": None,
            "composite_cost_status": "FORBIDDEN_NO_OVERLAPPING_PEAK_PRICING",
        }
    base["lifecycle_accounting"] = lifecycle_accounting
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
        "trial_execution_state": "UNATTEMPTED",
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
    *,
    stage1_qualification: bool = False,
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
        "startup_failed_trials": sum(1 for t in trials if t.get("trial_execution_state") == "STARTUP_FAILED"),
        "executed_trials": sum(1 for t in trials if t.get("trial_execution_state") == "EXECUTED"),
        "failed_or_other_trials": sum(
            v for k, v in counts.items() if k not in ("COMPLETED", "UNATTEMPTED", "INCOMPLETE_HOLD")
        ),
        "status_counts": counts,
    }
    atomic_write_json(output_dir / "bundle.json", bundle)
    if bundle.get("schema_version") == THREE_ARM_SCHEMA_VERSION:
        report = validate_three_arm_bundle(bundle)
        if bundle.get("frontier_xiv1_accounting_required") is True:
            xiv_errors: list[str] = []
            trials = bundle.get("trials") if isinstance(bundle.get("trials"), list) else []
            for trial in trials:
                if not isinstance(trial, dict) or trial.get("status") != "COMPLETED":
                    continue
                if not isinstance(trial.get("cgroup_v2"), dict):
                    xiv_errors.append(f"{trial.get('trial_id')}: missing Frontier XIV.1 hierarchical cgroup evidence")
                    continue
                if trial.get("phase_durations_ms") is None:
                    xiv_errors.append(f"{trial.get('trial_id')}: missing Frontier XIV.1 phase timing evidence")
                    continue
                verification = trial.get("verification") if isinstance(trial.get("verification"), dict) else {}
                binding = trial.get("executable_binding") if isinstance(trial.get("executable_binding"), dict) else {}
                receipt = {
                    "trial_id": trial.get("trial_id"),
                    "arm": trial.get("engine"),
                    "status": "completed",
                    "exit_code": trial.get("exit_code"),
                    "cleanup_verified": (trial.get("cleanup") or {}).get("cleanup_confirmed") is True,
                    "binary_binding_verified": bool(binding.get("binary_sha256")) and binding.get("binary_sha256") == (binding.get("identity") or {}).get("binary_sha256"),
                    "retained_disk_verified": (verification.get("host_disk_persistence_verification") or {}).get("runner_post_trial_debugfs_verified") is True,
                    "phase_durations_ms": trial.get("phase_durations_ms"),
                    "cgroup_v2": trial.get("cgroup_v2"),
                }
                validation = validate_xiv1_trial_receipt(receipt, XIV1_CONTRACT)
                trial["frontier_xiv1_validation"] = {
                    "qualified": validation.qualified,
                    "complete_economics_qualified": validation.complete_economics_qualified,
                    "errors": validation.errors,
                    "summary": validation.summary,
                }
                xiv_errors.extend(f"{trial.get('trial_id')}: {error}" for error in validation.errors)
                if validation.complete_economics_qualified:
                    xiv_errors.append(f"{trial.get('trial_id')}: complete lifecycle economics must remain unqualified")
            report["frontier_xiv1"] = {
                "valid": not xiv_errors,
                "complete_lifecycle_economics_qualified": False,
                "errors": xiv_errors,
            }
            if xiv_errors:
                report["valid"] = False
                report["verdict"] = "REJECTED"
                report.setdefault("errors", []).extend(xiv_errors)
            atomic_write_json(output_dir / "bundle.json", bundle)
    else:
        report = validate_bundle(bundle, competitive=competitive, stage1_qualification=stage1_qualification)
    atomic_write_json(output_dir / "summary.json", report)
    return report


def _read_cgroup_pids_strict(child_cgroup: Path | None) -> tuple[list[int] | None, str | None]:
    """Read PIDs from cgroup.procs; NEVER treat a read error as an empty group."""
    if child_cgroup is None:
        return [], None
    procs_file = child_cgroup / "cgroup.procs"
    try:
        raw = procs_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        err_no, err_name = _errno_info(exc)
        return None, f"cgroup.procs read error ({err_name or err_no}): {exc}"
    pids: list[int] = []
    for tok in raw.splitlines():
        tok = tok.strip()
        if not tok:
            continue
        if not tok.isdigit():
            return None, f"cgroup.procs malformed token: {tok!r}"
        pids.append(int(tok))
    return sorted(pids), None


def _read_cgroup_pids(child_cgroup: Path | None) -> list[int]:
    pids, _err = _read_cgroup_pids_strict(child_cgroup)
    return pids if pids is not None else []


def _live_pgroup_pids_strict(pgid: int) -> tuple[list[int] | None, str | None]:
    """Return non-zombie PIDs in pgid; NEVER treat /proc read failure as empty."""
    if pgid <= 0:
        return [], None
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return None, "/proc directory unavailable"
    try:
        entries = list(proc_root.iterdir())
    except OSError as exc:
        err_no, err_name = _errno_info(exc)
        return None, f"/proc enumeration failed ({err_name or err_no}): {exc}"
    live: list[int] = []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat = (entry / "stat").read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        except OSError as exc:
            err_no, err_name = _errno_info(exc)
            if err_no in (errno.ENOENT, errno.ESRCH):
                continue
            return None, f"/proc/{pid}/stat read error ({err_name or err_no}): {exc}"
        rparen = stat.rfind(")")
        if rparen == -1:
            return None, f"/proc/{pid}/stat malformed: missing ')' delimiter"
        fields = stat[rparen + 2 :].split()
        if len(fields) < 3:
            return None, f"/proc/{pid}/stat malformed: expected >=3 fields after comm, got {len(fields)}"
        state = fields[0]
        try:
            pgrp = int(fields[2])
        except ValueError:
            return None, f"/proc/{pid}/stat malformed: non-integer pgrp {fields[2]!r}"
        if pgrp == pgid and state not in ("Z", "X"):
            live.append(pid)
    return sorted(live), None


def _live_pgroup_pids(pgid: int) -> list[int]:
    pids, _err = _live_pgroup_pids_strict(pgid)
    return pids if pids is not None else []


def _terminate_trial_group(
    proc: subprocess.Popen[str],
    child_cgroup: Path | None,
    grace_s: float = DEFAULT_CLEANUP_GRACE_S,
) -> dict[str, Any]:
    """Kill ONLY this trial's own process group and child cgroup; fail closed on read error."""
    t_clean = time.monotonic()
    methods: list[str] = []

    if proc.pid > 0:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            methods.append("process_group_sigkill")
        except ProcessLookupError:
            methods.append("process_group_already_exited")
        except PermissionError:
            methods.append("process_group_permission_denied")

    if child_cgroup is not None and child_cgroup.exists():
        kill_file = child_cgroup / "cgroup.kill"
        used_cgroup_kill = False
        if kill_file.exists():
            try:
                kill_file.write_text("1\n", encoding="utf-8")
                methods.append("cgroup_kill")
                used_cgroup_kill = True
            except OSError:
                used_cgroup_kill = False
        if not used_cgroup_kill:
            init_pids, _init_err = _read_cgroup_pids_strict(child_cgroup)
            if init_pids is not None:
                for pid in init_pids:
                    if pid == os.getpid():
                        continue
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
            methods.append("cgroup_procs_sigkill")

    deadline = time.monotonic() + grace_s
    remaining_pids, cgroup_read_error = _read_cgroup_pids_strict(child_cgroup)
    pg_empty = False
    pg_read_error: str | None = None
    while time.monotonic() < deadline:
        leader_exited = proc.poll() is not None
        if leader_exited and proc.pid > 0:
            live_pg, pg_read_error = _live_pgroup_pids_strict(proc.pid)
            pg_empty = (live_pg is not None) and (len(live_pg) == 0)
        if leader_exited and pg_empty and remaining_pids is not None and len(remaining_pids) == 0:
            break
        if remaining_pids:
            for pid in remaining_pids:
                if pid == os.getpid():
                    continue
                try:
                    os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
        time.sleep(0.05)
        remaining_pids, cgroup_read_error = _read_cgroup_pids_strict(child_cgroup)

    cleanup_confirmed = (
        pg_empty
        and pg_read_error is None
        and cgroup_read_error is None
        and remaining_pids is not None
        and len(remaining_pids) == 0
    )
    return {
        "cleanup_confirmed": cleanup_confirmed,
        "cleanup_method": "+".join(methods) if methods else "none",
        "process_group_empty": pg_empty,
        "remaining_pids": remaining_pids,
        "cgroup_read_error": cgroup_read_error or pg_read_error,
        "cleanup_elapsed_ms": round((time.monotonic() - t_clean) * 1000.0, 3),
    }


def _errno_info(exc: BaseException | None) -> tuple[int | None, str | None]:
    if isinstance(exc, OSError) and exc.errno is not None:
        return int(exc.errno), errno.errorcode.get(int(exc.errno), f"ERRNO_{exc.errno}")
    return None, None


def _proc_cgroup_matches(pid: int, child_cgroup: Path) -> bool:
    """Require EXACT cgroup v2 path equality in /proc/<pid>/cgroup (no suffix match)."""
    cg_root = Path("/sys/fs/cgroup")
    try:
        rel = "/" + child_cgroup.resolve().relative_to(cg_root.resolve()).as_posix()
    except ValueError:
        return False
    try:
        proc_cg = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
    except OSError:
        return False
    for line in proc_cg.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0":
            return parts[2] == rel
    return False

def _place_pid_in_cgroup(
    child_pid: int,
    child_cgroup: Path | None,
    *,
    allow_sudo_fallback: bool = True,
    verify_proc_cgroup: bool = True,
    placement_timeout_s: float = DEFAULT_PLACEMENT_TIMEOUT_S,
) -> dict[str, Any]:
    """Place child_pid into child_cgroup without relaxing whole-host cgroup permissions.

    Tries direct unprivileged write first; records exact errno if denied.
    If EACCES/EPERM and allow_sudo_fallback is True, delegates ONLY this single PID
    write via `sudo -n tee <child_cgroup>/cgroup.procs` (child remains unprivileged).
    """
    if child_cgroup is None:
        return {
            "placed": True,
            "method": "no_cgroup",
            "direct_errno": None,
            "direct_errno_name": None,
            "final_errno": None,
            "final_errno_name": None,
            "error_detail": None,
            "in_cgroup_procs": False,
            "proc_cgroup_match": False,
        }

    procs_file = child_cgroup / "cgroup.procs"
    payload = f"{child_pid}\n"
    direct_errno: int | None = None
    direct_errno_name: str | None = None
    final_errno: int | None = None
    final_errno_name: str | None = None
    error_detail: str | None = None
    method = "direct_write"
    wrote = False

    try:
        procs_file.write_text(payload, encoding="utf-8")
        wrote = True
    except OSError as exc:
        direct_errno, direct_errno_name = _errno_info(exc)
        final_errno, final_errno_name = direct_errno, direct_errno_name
        error_detail = f"direct write to {procs_file} failed: {exc}"
        if (
            allow_sudo_fallback
            and direct_errno in (errno.EACCES, errno.EPERM)
            and shutil.which("sudo")
        ):
            method = "sudo_n_tee_pid"
            try:
                res = subprocess.run(
                    ["sudo", "-n", "tee", str(procs_file)],
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=placement_timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired as texc:
                error_detail = f"{error_detail}; sudo -n tee timed out after {placement_timeout_s}s: {texc}"
                res = None
            if res is not None and res.returncode == 0:
                wrote = True
                final_errno = None
                final_errno_name = None
                error_detail = None
            elif res is not None:
                error_detail = (
                    f"{error_detail}; sudo -n tee fallback rc={res.returncode} "
                    f"stderr={res.stderr.strip()}"
                )

    pids_now, pids_err = _read_cgroup_pids_strict(child_cgroup)
    in_procs = (pids_now is not None) and (child_pid in pids_now)
    if pids_err is not None and error_detail is None:
        error_detail = pids_err
    proc_match = _proc_cgroup_matches(child_pid, child_cgroup) if (wrote and verify_proc_cgroup) else wrote
    placed = bool(wrote and in_procs and proc_match)
    if wrote and not placed and error_detail is None:
        error_detail = f"membership verification failed (in_cgroup_procs={in_procs}, proc_cgroup_match={proc_match})"

    return {
        "placed": placed,
        "method": method,
        "direct_errno": direct_errno,
        "direct_errno_name": direct_errno_name,
        "final_errno": final_errno,
        "final_errno_name": final_errno_name,
        "error_detail": error_detail,
        "in_cgroup_procs": in_procs,
        "proc_cgroup_match": proc_match,
    }


DIAGNOSTIC_MEMORY_STAT_KEYS = (
    "anon",
    "file",
    "kernel",
    "slab",
    "sock",
    "shmem",
    "pgfault",
    "pgmajfault",
)
DIAGNOSTIC_MAX_SAMPLES = 500


def _sample_cgroup_memory_stat(child_cgroup: Path) -> dict[str, int | None]:
    sample: dict[str, int | None] = {}
    cur_file = child_cgroup / "memory.current"
    try:
        sample["memory_current_bytes"] = int(cur_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        sample["memory_current_bytes"] = None
    stat_file = child_cgroup / "memory.stat"
    parsed: dict[str, int] = {}
    try:
        for line in stat_file.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] in DIAGNOSTIC_MEMORY_STAT_KEYS:
                try:
                    parsed[parts[0]] = int(parts[1])
                except ValueError:
                    pass
    except OSError:
        pass
    for k in DIAGNOSTIC_MEMORY_STAT_KEYS:
        sample[k] = parsed.get(k)
    return sample


def _summarize_diagnostic_memory_samples(samples: list[dict[str, Any]]) -> dict[str, Any]:
    if not samples:
        return {"sample_count": 0}
    summary: dict[str, Any] = {"sample_count": len(samples)}
    for key in ("memory_current_bytes", "anon", "file", "kernel", "slab", "shmem"):
        vals = [s[key] for s in samples if isinstance(s.get(key), int)]
        summary[f"peak_{key}"] = max(vals) if vals else None
    for key in ("pgfault", "pgmajfault"):
        vals = [s[key] for s in samples if isinstance(s.get(key), int)]
        summary[f"final_{key}"] = vals[-1] if vals else None
    return summary


def resolve_expensive_executable(
    *,
    inputs_dir: Path,
    frozen_engine_commit: str,
    expensive_bin_arg: Path | None,
    expensive_binary_sha256_arg: str | None,
    expensive_instrumentation_commit_arg: str | None,
    expensive_retain_work_disk: bool,
    competitive: bool,
    stage1_qualification: bool,
    unpack_frozen_fn: Callable[[], Path],
) -> tuple[Path, str, str | None, dict[str, Any] | None]:
    """Resolve and strictly verify the Expensive executable without silent fallback.

    Returns: (executable_path, actual_sha256, instrumentation_commit_or_none, overhead_disclosure_or_none).
    """
    any_instr_flag = any(
        [
            expensive_bin_arg is not None,
            expensive_binary_sha256_arg is not None,
            expensive_instrumentation_commit_arg is not None,
            expensive_retain_work_disk,
        ]
    )
    if (competitive or stage1_qualification) and not any_instr_flag:
        raise ValueError(
            "strict competitive/stage1 qualification requires explicit instrumented executable binding "
            "(--expensive-bin, --expensive-binary-sha256, --expensive-instrumentation-commit, "
            "--expensive-retain-work-disk); refusing silent fallback to frozen archive binary"
        )
    if (competitive or stage1_qualification) and not expensive_retain_work_disk:
        raise ValueError(
            "strict competitive/stage1 qualification requires --expensive-retain-work-disk "
            "for independent host debugfs verification"
        )

    if any_instr_flag:
        missing: list[str] = []
        if expensive_bin_arg is None:
            missing.append("--expensive-bin")
        if not expensive_binary_sha256_arg:
            missing.append("--expensive-binary-sha256")
        if not expensive_instrumentation_commit_arg:
            missing.append("--expensive-instrumentation-commit")
        if missing:
            raise ValueError(
                f"incomplete instrumented executable configuration (missing {', '.join(missing)}); "
                "refusing silent fallback to frozen archive binary"
            )
        assert expensive_bin_arg is not None
        assert expensive_binary_sha256_arg is not None
        assert expensive_instrumentation_commit_arg is not None

        expected_sha = expensive_binary_sha256_arg.strip().lower()
        instr_commit = expensive_instrumentation_commit_arg.strip().lower()
        if not HEX64_RE.match(expected_sha):
            raise ValueError(f"--expensive-binary-sha256 must be 64-char lowercase hex, got {expensive_binary_sha256_arg!r}")
        if not HEX40_RE.match(instr_commit):
            raise ValueError(
                f"--expensive-instrumentation-commit must be 40-char lowercase hex, got {expensive_instrumentation_commit_arg!r}"
            )
        if instr_commit == frozen_engine_commit.lower():
            raise ValueError(
                f"--expensive-instrumentation-commit ({instr_commit}) must be distinct from frozen "
                f"engine commit ({frozen_engine_commit})"
            )

        exe_path = expensive_bin_arg.resolve()
        if not exe_path.is_file():
            raise ValueError(f"--expensive-bin does not exist or is not a file: {exe_path}")
        if not os.access(exe_path, os.X_OK):
            raise ValueError(f"--expensive-bin is not executable: {exe_path}")

        actual_sha = sha256_file(exe_path)
        if actual_sha != expected_sha:
            raise ValueError(
                f"--expensive-bin SHA-256 mismatch for {exe_path}: actual={actual_sha} != expected={expected_sha}"
            )

        disclosure = {
            "instrumented": True,
            "frozen_engine_commit": frozen_engine_commit,
            "instrumentation_commit": instr_commit,
            "binary_sha256": actual_sha,
            "retain_work_disk_enabled": bool(expensive_retain_work_disk),
            "overhead_sources": [
                "work_disk_fsync_sync_all",
                "explicit_work_disk_copy_to_EXPENSIVE_RETAIN_WORK_DISK",
            ],
            "attribution_policy": (
                "Opt-in example-only retention instrumentation adds post-trial sync_all() and "
                "working-disk copy overhead; disclose separately and do not attribute to a "
                "frozen-engine performance regression."
            ),
            "engine_core_modified": False,
        }
        return exe_path, actual_sha, instr_commit, disclosure

    # Non-competitive explicit frozen fallback path
    frozen_bin = unpack_frozen_fn()
    if not frozen_bin.is_file():
        raise ValueError(f"missing verified frozen coding_agent_eval binary: {frozen_bin}")
    return frozen_bin, sha256_file(frozen_bin), None, None


def _run_in_cgroup(
    cmd: list[str],
    env: dict[str, str],
    child_cgroup: Path | None,
    timeout_s: float,
    cleanup_grace_s: float = DEFAULT_CLEANUP_GRACE_S,
    allow_sudo_placement: bool = True,
    verify_proc_cgroup: bool = True,
    placement_timeout_s: float = DEFAULT_PLACEMENT_TIMEOUT_S,
    diagnostic_memory_stat_interval_ms: int | None = None,
    diagnostic_samples_out: list[dict[str, Any]] | None = None,
    hierarchy_sampler: HierarchySampler | None = None,
) -> tuple[int | None, bool, str, str, float, dict[str, Any], dict[str, Any]]:
    """Run cmd as the same unprivileged runner identity inside child_cgroup via sync-pipe gate.

    Guarantees ZERO bytes of cmd execute until child PID membership in child_cgroup
    is confirmed (or fails cleanly returning placement error with exact errno).
    """
    gate_r, gate_w = os.pipe()
    gate_code = (
        "import os, sys; "
        "fd = int(sys.argv[1]); "
        "data = os.read(fd, 1); "
        "os.close(fd); "
        "os._exit(125) if data != b'G' else None; "
        "os.execvpe(sys.argv[2], sys.argv[2:], os.environ)"
    )
    wrapper_cmd = [sys.executable, "-c", gate_code, str(gate_r), *cmd]

    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(
            wrapper_cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            pass_fds=(gate_r,),
        )
    except OSError as exc:
        os.close(gate_r)
        os.close(gate_w)
        err_no, err_name = _errno_info(exc)
        return (
            None,
            False,
            "",
            str(exc),
            (time.monotonic() - t0) * 1000.0,
            {
                "cleanup_confirmed": True,
                "cleanup_method": "spawn_failed",
                "process_group_empty": True,
                "remaining_pids": [],
                "cgroup_read_error": None,
                "cleanup_elapsed_ms": 0.0,
            },
            {
                "placed": False,
                "method": "popen_failed",
                "direct_errno": err_no,
                "direct_errno_name": err_name,
                "final_errno": err_no,
                "final_errno_name": err_name,
                "error_detail": f"Popen failed: {exc}",
                "in_cgroup_procs": False,
                "proc_cgroup_match": False,
            },
        )
    finally:
        try:
            os.close(gate_r)
        except OSError:
            pass

    # Place paused child into trial cgroup BEFORE releasing gate to exec cmd
    t_place = time.monotonic()
    placement = _place_pid_in_cgroup(
        proc.pid,
        child_cgroup,
        allow_sudo_fallback=allow_sudo_placement,
        verify_proc_cgroup=verify_proc_cgroup,
        placement_timeout_s=placement_timeout_s,
    )
    placement["placement_elapsed_ms"] = round((time.monotonic() - t_place) * 1000.0, 3)
    if not placement["placed"]:
        try:
            os.close(gate_w)
        except OSError:
            pass
        cleanup = _terminate_trial_group(proc, child_cgroup, grace_s=cleanup_grace_s)
        try:
            stdout, stderr = proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""
        if hierarchy_sampler is not None:
            try:
                cleanup["hierarchical_sampler_receipt"] = hierarchy_sampler.stop()
            except Exception as exc:
                cleanup["hierarchical_sampler_receipt"] = {"errors": [f"sampler_not_started:{type(exc).__name__}:{exc}"]}
        wall_ms = (time.monotonic() - t0) * 1000.0
        return None, False, stdout, stderr, wall_ms, cleanup, placement

    if hierarchy_sampler is not None:
        try:
            hierarchy_sampler.set_process_group(proc.pid)
            hierarchy_sampler.start()
        except Exception as exc:
            try:
                os.close(gate_w)
            except OSError:
                pass
            cleanup = _terminate_trial_group(proc, child_cgroup, grace_s=cleanup_grace_s)
            try:
                stdout, stderr = proc.communicate(timeout=1.0)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", ""
            cleanup["hierarchical_sampler_error"] = f"{type(exc).__name__}: {exc}"
            sampler_receipt = hierarchy_sampler.stop()
            sampler_receipt["errors"] = [*sampler_receipt.get("errors", []), cleanup["hierarchical_sampler_error"]]
            sampler_receipt["sampling_diagnostics"] = sampling_diagnostics(sampler_receipt)
            cleanup["hierarchical_sampler_receipt"] = sampler_receipt
            placement["placed"] = False
            placement["error_detail"] = cleanup["hierarchical_sampler_error"]
            return None, False, stdout, stderr, (time.monotonic() - t0) * 1000.0, cleanup, placement

    # Release child to exec trial command inside confirmed cgroup
    try:
        os.write(gate_w, b"G")
    finally:
        os.close(gate_w)

    stop_sampler: threading.Event | None = None
    sampler_thread: threading.Thread | None = None
    if (
        diagnostic_memory_stat_interval_ms is not None
        and diagnostic_samples_out is not None
        and child_cgroup is not None
    ):
        stop_sampler = threading.Event()
        interval_s = max(0.01, float(diagnostic_memory_stat_interval_ms) / 1000.0)

        def _sampler() -> None:
            while not stop_sampler.is_set() and len(diagnostic_samples_out) < DIAGNOSTIC_MAX_SAMPLES:
                snap = _sample_cgroup_memory_stat(child_cgroup)
                snap["t_ms"] = round((time.monotonic() - t0) * 1000.0, 3)
                diagnostic_samples_out.append(snap)
                stop_sampler.wait(interval_s)

        sampler_thread = threading.Thread(target=_sampler, daemon=True)
        sampler_thread.start()

    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        if stop_sampler is not None:
            stop_sampler.set()
        if sampler_thread is not None:
            sampler_thread.join(timeout=1.0)
        wall_ms = (time.monotonic() - t0) * 1000.0
        t_clean = time.monotonic()
        stray_pids, stray_err = _read_cgroup_pids_strict(child_cgroup)
        live_pg, pg_err = _live_pgroup_pids_strict(proc.pid)
        pg_empty = (pg_err is None) and (live_pg is not None) and (len(live_pg) == 0)
        if stray_err is not None or pg_err is not None:
            cleanup = {
                "cleanup_confirmed": False,
                "cleanup_method": "read_error_fail_closed",
                "process_group_empty": pg_empty,
                "remaining_pids": stray_pids,
                "cgroup_read_error": stray_err or pg_err,
                "cleanup_elapsed_ms": round((time.monotonic() - t_clean) * 1000.0, 3),
            }
        elif stray_pids or live_pg:
            cleanup = _terminate_trial_group(proc, child_cgroup, grace_s=cleanup_grace_s)
        else:
            cleanup = {
                "cleanup_confirmed": True,
                "cleanup_method": "clean_exit_verified",
                "process_group_empty": True,
                "remaining_pids": [],
                "cgroup_read_error": None,
                "cleanup_elapsed_ms": round((time.monotonic() - t_clean) * 1000.0, 3),
            }
        if hierarchy_sampler is not None:
            try:
                cleanup["hierarchical_sampler_receipt"] = hierarchy_sampler.stop()
            except Exception as exc:
                cleanup["hierarchical_sampler_receipt"] = {"errors": [f"sampler_stop:{type(exc).__name__}:{exc}"]}
        return proc.returncode, False, stdout, stderr, wall_ms, cleanup, placement
    except subprocess.TimeoutExpired as exc:
        if stop_sampler is not None:
            stop_sampler.set()
        if sampler_thread is not None:
            sampler_thread.join(timeout=1.0)
        cleanup = _terminate_trial_group(proc, child_cgroup, grace_s=cleanup_grace_s)
        try:
            stdout, stderr = proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        wall_ms = (time.monotonic() - t0) * 1000.0
        if hierarchy_sampler is not None:
            try:
                cleanup["hierarchical_sampler_receipt"] = hierarchy_sampler.stop()
            except Exception as sampler_exc:
                cleanup["hierarchical_sampler_receipt"] = {"errors": [f"sampler_stop:{type(sampler_exc).__name__}:{sampler_exc}"]}
        return None, True, stdout, stderr, wall_ms, cleanup, placement


def preflight_child_placement(
    parent_dir: Path,
    *,
    allow_sudo_placement: bool = True,
    verify_proc_cgroup: bool = True,
    timeout_s: float = DEFAULT_PREFLIGHT_TIMEOUT_S,
    placement_timeout_s: float = DEFAULT_PLACEMENT_TIMEOUT_S,
) -> dict[str, Any]:
    """Spawn a harmless probe child under the exact runner identity inside a trial cgroup."""
    probe_name = "_preflight_placement_probe"
    cg_ver = prepare_trial_cgroup(parent_dir, probe_name)
    probe_dir = Path(cg_ver["child_path"])
    runner_uid = os.getuid()
    runner_gid = os.getgid()

    if not cg_ver["verified"]:
        return {
            "verified": False,
            "runner_uid": runner_uid,
            "runner_gid": runner_gid,
            "child_uid": None,
            "child_gid": None,
            "cgroup_verification": cg_ver,
            "placement": None,
            "cleanup": None,
            "error_detail": f"probe cgroup not verified: missing={cg_ver['missing_controllers']}",
        }

    probe_cmd = [
        sys.executable,
        "-c",
        "import json, os; print(json.dumps({'uid': os.getuid(), 'gid': os.getgid()}))",
    ]
    rc, timed_out, stdout, stderr, wall_ms, cleanup, placement = _run_in_cgroup(
        probe_cmd,
        os.environ.copy(),
        probe_dir,
        timeout_s=timeout_s,
        cleanup_grace_s=2.0,
        allow_sudo_placement=allow_sudo_placement,
        verify_proc_cgroup=verify_proc_cgroup,
        placement_timeout_s=placement_timeout_s,
    )
    try:
        probe_dir.rmdir()
    except OSError:
        pass

    child_uid: int | None = None
    child_gid: int | None = None
    if rc == 0 and stdout.strip():
        try:
            info = json.loads(stdout.strip().splitlines()[-1])
            child_uid = info.get("uid")
            child_gid = info.get("gid")
        except json.JSONDecodeError:
            pass

    identity_ok = (child_uid == runner_uid) and (child_gid == runner_gid)
    verified = bool(
        placement.get("placed")
        and rc == 0
        and not timed_out
        and identity_ok
        and cleanup.get("cleanup_confirmed")
    )
    error_detail = placement.get("error_detail")
    if not verified and error_detail is None:
        error_detail = (
            f"probe failed rc={rc} timed_out={timed_out} identity_ok={identity_ok} "
            f"cleanup_confirmed={cleanup.get('cleanup_confirmed')} stderr={stderr.strip()}"
        )
    return {
        "verified": verified,
        "runner_uid": runner_uid,
        "runner_gid": runner_gid,
        "child_uid": child_uid,
        "child_gid": child_gid,
        "identity_match": identity_ok,
        "exit_code": rc,
        "timed_out": timed_out,
        "elapsed_ms": round(wall_ms, 3),
        "cgroup_verification": cg_ver,
        "placement": placement,
        "cleanup": cleanup,
        "error_detail": error_detail,
    }

def _verify_ext4_debugfs(
    disk_path: Path,
    *,
    trial_id: str | None = None,
    engine: str | None = None,
    guest_rel_path: str = "/workspace/final_state.txt",
    input_disk_sha256: str | None = None,
) -> dict[str, Any]:
    """Independently verify final ext4 disk state at /workspace/final_state.txt with full transcript."""
    t0 = time.monotonic()
    debugfs = shutil.which("debugfs")
    if not debugfs:
        return {
            "trial_id": trial_id,
            "engine": engine,
            "status": "UNAVAILABLE",
            "verified": None,
            "method": "independent_debugfs_cat",
            "disk_path_checked": str(disk_path),
            "disk_sha256": None,
            "input_disk_sha256": input_disk_sha256,
            "disk_mutated_from_input": None,
            "checked_fs_path": guest_rel_path,
            "command": None,
            "exit_code": None,
            "stdout": None,
            "stderr": "debugfs binary not found in PATH",
            "marker_expected": "AGENT_PERSIST_MARKER_OK",
            "marker_matched": None,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        }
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
            "command": [debugfs, "-R", f"cat {guest_rel_path}", str(disk_path)],
            "exit_code": None,
            "stdout": "",
            "stderr": f"final working disk missing: {disk_path}",
            "marker_expected": "AGENT_PERSIST_MARKER_OK",
            "marker_matched": False,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
        }
    disk_sha = sha256_file(disk_path)
    mutated = (disk_sha != input_disk_sha256) if input_disk_sha256 else None
    cmd = [debugfs, "-R", f"cat {guest_rel_path}", str(disk_path)]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)
    marker_ok = (res.returncode == 0) and (res.stdout.strip() == "AGENT_PERSIST_MARKER_OK")
    verified = bool(marker_ok and (mutated is not False))
    return {
        "trial_id": trial_id,
        "engine": engine,
        "status": "VERIFIED" if verified else "FAILED",
        "verified": verified,
        "method": "independent_debugfs_cat",
        "disk_path_checked": str(disk_path),
        "disk_sha256": disk_sha,
        "input_disk_sha256": input_disk_sha256,
        "disk_mutated_from_input": mutated,
        "checked_fs_path": guest_rel_path,
        "command": cmd,
        "exit_code": res.returncode,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "marker_expected": "AGENT_PERSIST_MARKER_OK",
        "marker_matched": marker_ok,
        "elapsed_ms": elapsed_ms,
    }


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
    session_budget_s: int | None = None,
    upload_reserve_s: int = DEFAULT_UPLOAD_RESERVE_S,
    expensive_retain_work_disk: bool = False,
    stage1_qualification: bool = False,
    diagnostic_mode: bool = False,
    diagnostic_memory_stat_interval_ms: int | None = None,
    instrumentation_overhead_disclosure: dict[str, Any] | None = None,
    trial_executor: Callable[[dict[str, Any], Path, dict[str, Any]], dict[str, Any]] | None = None,
    three_arm_mode: bool = False,
    qualification_stage: str | None = None,
    schedule_override: list[dict[str, Any]] | None = None,
    frontier_xiv1_cgroup: bool = False,
    arm_executables: dict[str, Path] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Execute or checkpoint a Frontier XIII.1 stage session.

    Writes schedule.json and initial UNATTEMPTED bundle.json BEFORE any trial runs,
    then checkpoints atomically after every trial.
    """
    strict_mode = bool(competitive or stage1_qualification or three_arm_mode)
    if three_arm_mode and not frontier_xiv1_cgroup and trial_executor is None:
        raise ValueError("three-arm Frontier XIV.1 production sessions require hierarchical cgroup accounting")
    if frontier_xiv1_cgroup and not three_arm_mode:
        raise ValueError("Frontier XIV.1 hierarchical accounting requires --three-arm")
    if competitive and stage1_qualification:
        raise ValueError("cannot combine --competitive with --stage1-qualification")
    if strict_mode and diagnostic_mode and not three_arm_mode:
        raise ValueError("cannot combine --diagnostic-mode with strict --competitive or --stage1-qualification")
    if diagnostic_memory_stat_interval_ms is not None:
        if not diagnostic_mode:
            raise ValueError("--diagnostic-memory-stat-interval-ms requires --diagnostic-mode")
        if diagnostic_memory_stat_interval_ms < 10:
            raise ValueError("--diagnostic-memory-stat-interval-ms must be >= 10 ms")

    output_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    schedule = schedule_override or (build_three_arm_schedule(pairs, stage=qualification_stage or "primary") if three_arm_mode else build_schedule(pairs))
    if three_arm_mode:
        stage = qualification_stage or ""
        expected_triplets = {"stage1": 1, "primary": 18, "diagnostic": 3}.get(stage)
        if expected_triplets != pairs:
            raise ValueError(f"invalid three-arm stage/count: {stage!r} requires {expected_triplets!r} triplets")
        if not competitive:
            raise ValueError("Frontier XIII.1 stage sessions require strict cgroup accounting")
        if diagnostic_mode != (stage == "diagnostic"):
            raise ValueError("diagnostic mode must match the isolated diagnostic stage")
        if expensive_retain_work_disk is not True:
            raise ValueError("Frontier XIII.1 requires retained work-disk persistence verification")
        if stage == "diagnostic":
            if diagnostic_memory_stat_interval_ms is None or diagnostic_memory_stat_interval_ms < 10:
                raise ValueError("diagnostic stage requires memory.stat sampling interval >= 10 ms")
        elif diagnostic_memory_stat_interval_ms is not None:
            raise ValueError("Stage 1 and primary must not sample diagnostic memory")
        schedule_errors = validate_schedule(schedule, stage=stage)
        if schedule_errors:
            raise ValueError("invalid pre-recorded Frontier XIII.1 schedule: " + "; ".join(schedule_errors))
    schema_version = THREE_ARM_SCHEMA_VERSION if three_arm_mode else SCHEMA_VERSION
    atomic_write_json(
        output_dir / "schedule.json",
        {
            "schema_version": schema_version,
            "created_at_utc": utc_now_iso(),
            "qualification_stage": qualification_stage,
            "declared_pairs": pairs,
            "declared_trials": len(schedule),
            "competitive": competitive and not (three_arm_mode and diagnostic_mode),
            "trials": schedule,
            "total_study_trials": 66 if three_arm_mode else len(schedule),
        },
    )

    bundle: dict[str, Any] = {
        "schema_version": schema_version,
        "frontier_xiv1_accounting_required": bool(frontier_xiv1_cgroup),
        "qualification_stage": qualification_stage,
        "schedule": schedule,
        "three_arm_mode": three_arm_mode,
        "session_started_at_utc": utc_now_iso(),
        "session_status": "IN_PROGRESS",
        "competitive": competitive and not (three_arm_mode and diagnostic_mode),
        "stage1_qualification": stage1_qualification,
        "diagnostic_mode": diagnostic_mode,
        "diagnostic_memory_stat_interval_ms": diagnostic_memory_stat_interval_ms,
        "expensive_retain_work_disk": bool(expensive_retain_work_disk),
        "instrumentation_overhead_disclosure": instrumentation_overhead_disclosure,
        "arm_configurations": configs_for_stage(qualification_stage or "primary") if three_arm_mode else None,
        "study_expected_trials_total": 66 if three_arm_mode else len(schedule),
        "declared_pairs": pairs,
        "declared_trials": len(schedule),
        "resource_contract": {"vcpus": 1, "memory_mib": 256},
        "pinned_identities": pinned_identities,
        "session_budget_s": session_budget_s,
        "upload_reserve_s": upload_reserve_s,
        "trial_timeout_s": trial_timeout_s,
        "deadline_stop_reason": None,
        "cleanup_hold_reason": None,
        "startup_error": None,
        "cgroup_parent_preflight": None,
        "cgroup_placement_preflight": None,
        "trials": [_make_unattempted_trial(item) for item in schedule],
    }

    # Check in initial UNATTEMPTED bundle before any execution
    _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)

    if trial_executor is None:
        try:
            parent_preflight = verify_cgroup_parent(cgroup_parent)
        except Exception as exc:
            err_no, err_name = _errno_info(exc)
            msg = f"{type(exc).__name__}: {exc}"
            bundle["session_status"] = "INCOMPLETE_HOLD"
            bundle["preflight_hold_reason"] = f"CGROUP_V2_PARENT_PREFLIGHT_EXCEPTION: {msg}"
            bundle["startup_error"] = {
                "stage": "cgroup_parent_preflight",
                "trial_id": None,
                "errno": err_no,
                "errno_name": err_name,
                "message": msg,
            }
            bundle["session_finished_at_utc"] = utc_now_iso()
            report = _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
            return bundle, report
        bundle["cgroup_parent_preflight"] = parent_preflight
        if strict_mode and not parent_preflight["parent_verified"]:
            bundle["session_status"] = "INCOMPLETE_HOLD"
            bundle["preflight_hold_reason"] = (
                "CGROUP_V2_PARENT_UNVERIFIED: missing controllers "
                + ",".join(parent_preflight["missing_controllers"])
            )
            bundle["startup_error"] = {
                "stage": "cgroup_parent_preflight",
                "trial_id": None,
                "errno": None,
                "errno_name": None,
                "message": bundle["preflight_hold_reason"],
            }
            bundle["session_finished_at_utc"] = utc_now_iso()
            report = _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
            return bundle, report

        try:
            placement_preflight = preflight_child_placement(cgroup_parent)
        except Exception as exc:
            err_no, err_name = _errno_info(exc)
            msg = f"{type(exc).__name__}: {exc}"
            placement_preflight = {
                "verified": False,
                "runner_uid": os.getuid(),
                "runner_gid": os.getgid(),
                "child_uid": None,
                "child_gid": None,
                "identity_match": False,
                "exit_code": None,
                "timed_out": False,
                "elapsed_ms": 0.0,
                "cgroup_verification": None,
                "placement": None,
                "cleanup": {
                    "cleanup_confirmed": False,
                    "cleanup_method": "preflight_exception",
                    "process_group_empty": False,
                    "remaining_pids": None,
                    "cgroup_read_error": msg,
                    "cleanup_elapsed_ms": 0.0,
                },
                "error_detail": msg,
            }
            bundle["cgroup_placement_preflight"] = placement_preflight
            atomic_write_json(output_dir / "placement-preflight.json", placement_preflight)
            bundle["session_status"] = "INCOMPLETE_HOLD"
            bundle["preflight_hold_reason"] = f"CGROUP_V2_PLACEMENT_PREFLIGHT_EXCEPTION: {msg}"
            bundle["startup_error"] = {
                "stage": "cgroup_placement_preflight",
                "trial_id": None,
                "errno": err_no,
                "errno_name": err_name,
                "direct_errno": err_no,
                "direct_errno_name": err_name,
                "message": msg,
            }
            bundle["session_finished_at_utc"] = utc_now_iso()
            report = _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
            return bundle, report
        bundle["cgroup_placement_preflight"] = placement_preflight
        atomic_write_json(output_dir / "placement-preflight.json", placement_preflight)
        _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
        if strict_mode and not placement_preflight["verified"]:
            pl = placement_preflight.get("placement") or {}
            bundle["session_status"] = "INCOMPLETE_HOLD"
            bundle["preflight_hold_reason"] = (
                "CGROUP_V2_CHILD_PLACEMENT_FAILED: "
                + str(placement_preflight.get("error_detail"))
            )
            bundle["startup_error"] = {
                "stage": "cgroup_placement_preflight",
                "trial_id": None,
                "errno": pl.get("final_errno") or pl.get("direct_errno"),
                "errno_name": pl.get("final_errno_name") or pl.get("direct_errno_name"),
                "direct_errno": pl.get("direct_errno"),
                "direct_errno_name": pl.get("direct_errno_name"),
                "message": placement_preflight.get("error_detail"),
            }
            bundle["session_finished_at_utc"] = utc_now_iso()
            report = _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
            return bundle, report

    deadline_monotonic = (time.monotonic() + float(session_budget_s)) if session_budget_s is not None else None
    stopped_early_status: str | None = None

    for idx, item in enumerate(schedule):
        if deadline_monotonic is not None:
            remaining_s = deadline_monotonic - time.monotonic()
            if not trial_window_available(remaining_s, trial_timeout_s, upload_reserve_s):
                bundle["deadline_stop_reason"] = (
                    f"SESSION_BUDGET_RESERVE_REACHED: remaining_s={remaining_s:.1f}s < "
                    f"trial_timeout_s={trial_timeout_s}s + upload_reserve_s={upload_reserve_s}s "
                    f"before {item['trial_id']} (reserve preserved)"
                )
                stopped_early_status = "DEADLINE_RESERVE_STOP"
                break
        tid = item["trial_id"]
        if trial_executor is not None:
            trial_record = trial_executor(item, output_dir, bundle)
        else:
            if three_arm_mode:
                stage_identities = identities_for_stage(qualification_stage or "primary")
                if item["engine"] == "firecracker":
                    executable = firecracker_bin
                    expected_sha = THREE_ARM_IDENTITIES["firecracker"]["binary_sha256"]
                else:
                    executable = (arm_executables or {}).get(item["engine"])
                    expected_sha = stage_identities[item["engine"]]["binary_sha256"]
                if executable is None or not executable.is_file():
                    trial_record = _make_unattempted_trial(item)
                    trial_record.update({
                        "status": "INCOMPLETE_HOLD",
                        "trial_execution_state": "STARTUP_FAILED",
                        "failure_reason": f"MISSING_PINNED_EXECUTABLE_FOR_ARM: {item['engine']}",
                    })
                    bundle["trials"][idx] = trial_record
                    bundle["session_status"] = "INCOMPLETE_HOLD"
                    bundle["startup_error"] = {"stage": "per_trial_executable_binding", "trial_id": tid, "message": trial_record["failure_reason"]}
                    for remaining in range(idx + 1, len(schedule)):
                        bundle["trials"][remaining] = _make_unattempted_trial(schedule[remaining])
                    stopped_early_status = "INCOMPLETE_HOLD"
                    _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
                    break
                actual_sha = sha256_file(executable)
                if actual_sha != expected_sha:
                    trial_record = _make_unattempted_trial(item)
                    trial_record.update({
                        "status": "INCOMPLETE_HOLD",
                        "trial_execution_state": "STARTUP_FAILED",
                        "failure_reason": f"PER_TRIAL_EXECUTABLE_IDENTITY_MISMATCH: actual={actual_sha} expected={expected_sha}",
                        "executable_binding": {"binary_path": str(executable), "binary_sha256": actual_sha, "expected_binary_sha256": expected_sha},
                    })
                    bundle["trials"][idx] = trial_record
                    bundle["session_status"] = "INCOMPLETE_HOLD"
                    bundle["startup_error"] = {"stage": "per_trial_executable_binding", "trial_id": tid, "message": trial_record["failure_reason"]}
                    for remaining in range(idx + 1, len(schedule)):
                        bundle["trials"][remaining] = _make_unattempted_trial(schedule[remaining])
                    stopped_early_status = "INCOMPLETE_HOLD"
                    _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
                    break

            hierarchy_root: Path | None = None
            if frontier_xiv1_cgroup:
                try:
                    hierarchy = prepare_trial_hierarchy(cgroup_parent, tid)
                    hierarchy_root = Path(hierarchy["trial_root_path"])
                    child_dir = Path(hierarchy["producer_path"])
                    cg_ver = {
                        **hierarchy,
                        "verified": bool(hierarchy["hierarchy_verified"]),
                        "parent_verified": True,
                        "child_verified": bool(hierarchy["hierarchy_verified"]),
                        "child_controllers": hierarchy["producer_controllers"],
                        "child_path": str(child_dir),
                        "missing_controllers": [],
                    }
                except Exception as exc:
                    hierarchy_root = cgroup_parent / tid
                    child_dir = hierarchy_root / "producer"
                    cg_ver = {
                        "verified": False,
                        "parent_verified": False,
                        "child_verified": False,
                        "child_controllers": [],
                        "child_path": str(child_dir),
                        "missing_controllers": [f"hierarchy_creation_failed:{type(exc).__name__}:{exc}"],
                        "error_detail": f"{type(exc).__name__}: {exc}",
                    }
            else:
                cg_ver = prepare_trial_cgroup(cgroup_parent, tid)
                child_dir = Path(cg_ver["child_path"])
            if strict_mode and not cg_ver["verified"]:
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
                t_trial_start = time.monotonic()
                with tempfile.TemporaryDirectory(prefix=f"f13_{tid}_") as tmp_s:
                    tmp_dir = Path(tmp_s)
                    trial_disk = tmp_dir / "input_work.ext4"
                    fc_final_disk = tmp_dir / "fc_final_work.ext4"
                    exp_final_disk = tmp_dir / "expensive_final_work.ext4"
                    fc_report_path = tmp_dir / "fc_report.json"

                    t_clone = time.monotonic()
                    clone_cpu_0 = _rusage_self_ms()
                    clone_io_r0, clone_io_w0, clone_io_src0 = _read_proc_self_io()
                    shutil.copyfile(agent_ext4, trial_disk)
                    trial_disk.chmod(0o644)
                    disk_clone_ms = (time.monotonic() - t_clone) * 1000.0
                    clone_cpu_ms, clone_cpu_status = _checked_delta_ms(clone_cpu_0, _rusage_self_ms())
                    clone_io_r1, clone_io_w1, clone_io_src1 = _read_proc_self_io()
                    if clone_io_src0 == "PROC_SELF_IO" and clone_io_src1 == "PROC_SELF_IO":
                        clone_io_read, r_st = _checked_delta_int(clone_io_r0, clone_io_r1)
                        clone_io_write, w_st = _checked_delta_int(clone_io_w0, clone_io_w1)
                        clone_io_status = (
                            "PROC_SELF_IO_DELTA" if (r_st == "MEASURED" and w_st == "MEASURED") else "INVALID_NEGATIVE_DELTA"
                        )
                    else:
                        clone_io_read, clone_io_write, clone_io_status = None, None, "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP"

                    env = (bind_arm_environment(os.environ, item["engine"], qualification_stage or "primary")
                           if three_arm_mode else os.environ.copy())
                    runtime_environment_binding = (
                        {name: env.get(name) for name in item["environment"]}
                        if three_arm_mode else None
                    )
                    if not three_arm_mode:
                        for control_var in ("EXPENSIVE_WORK_DISK_COPY_MODE", "EXPENSIVE_PROFILE_PHASE", "EXPENSIVE_RETAIN_WORK_DISK"):
                            env.pop(control_var, None)
                    is_expensive_arm = item["engine"] != "firecracker"
                    if three_arm_mode:
                        selected_expensive_bin = (arm_executables or {}).get(item["engine"])
                    else:
                        selected_expensive_bin = expensive_bin
                    if is_expensive_arm:
                        if selected_expensive_bin is None:
                            raise RuntimeError(f"no explicitly pinned executable for arm {item['engine']}")
                        assert kernel_path and initramfs_path
                        env["EXPENSIVE_TEST_KERNEL"] = str(kernel_path)
                        env["EXPENSIVE_TEST_INITRAMFS"] = str(initramfs_path)
                        env["EXPENSIVE_AGENT_DISK"] = str(trial_disk)
                        if expensive_retain_work_disk:
                            env["EXPENSIVE_RETAIN_WORK_DISK"] = str(exp_final_disk)
                        cmd = [str(selected_expensive_bin)]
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
                            "--retain-work-disk",
                            str(fc_final_disk),
                        ]

                    diag_samples: list[dict[str, Any]] | None = [] if (diagnostic_mode and diagnostic_memory_stat_interval_ms is not None) else None
                    hierarchy_sampler = (
                        HierarchySampler(hierarchy_root, child_dir, interval_ms=25)
                        if frontier_xiv1_cgroup and hierarchy_root is not None else None
                    )
                    try:
                        rc, timed_out, stdout, stderr, wall_ms, cleanup_info, placement_info = _run_in_cgroup(
                            cmd,
                            env,
                            child_dir if cg_ver["verified"] else None,
                            trial_timeout_s,
                            diagnostic_memory_stat_interval_ms=diagnostic_memory_stat_interval_ms if diagnostic_mode else None,
                            diagnostic_samples_out=diag_samples,
                            hierarchy_sampler=hierarchy_sampler,
                        )
                    except Exception as exc:
                        err_no, err_name = _errno_info(exc)
                        rc, timed_out, stdout, stderr, wall_ms = None, False, "", str(exc), 0.0
                        cleanup_info = {
                            "cleanup_confirmed": False,
                            "cleanup_method": "exception",
                            "process_group_empty": False,
                            "remaining_pids": None,
                            "cgroup_read_error": f"{type(exc).__name__}: {exc}",
                            "cleanup_elapsed_ms": 0.0,
                        }
                        placement_info = {
                            "placed": False,
                            "method": "exception",
                            "direct_errno": err_no,
                            "direct_errno_name": err_name,
                            "final_errno": err_no,
                            "final_errno_name": err_name,
                            "error_detail": f"{type(exc).__name__}: {exc}",
                            "in_cgroup_procs": False,
                            "proc_cgroup_match": False,
                        }
                    cg_counters = read_cgroup_v2_counters(child_dir, cg_ver)
                    xiv1_accounting: dict[str, Any] | None = None
                    xiv1_sampler_receipt = cleanup_info.get("hierarchical_sampler_receipt")
                    if frontier_xiv1_cgroup:
                        if hierarchy_root is None or not isinstance(xiv1_sampler_receipt, dict):
                            cleanup_info["cleanup_confirmed"] = False
                            cleanup_info["hierarchical_accounting_error"] = "hierarchical sampler or trial-root cgroup missing"
                        else:
                            try:
                                measured_wall_ms = (
                                    float(xiv1_sampler_receipt["trial_end_monotonic_s"])
                                    - float(xiv1_sampler_receipt["trial_start_monotonic_s"])
                                ) * 1000.0
                                xiv1_accounting = collect_hierarchical_accounting(
                                    hierarchy_root, child_dir, xiv1_sampler_receipt,
                                    measured_wall_ms,
                                    interval_ms=25,
                                )
                            except Exception as exc:
                                cleanup_info["cleanup_confirmed"] = False
                                cleanup_info["hierarchical_accounting_error"] = f"{type(exc).__name__}: {exc}"
                                cleanup_info["hierarchical_accounting_diagnostics"] = (
                                    exc.diagnostics if isinstance(exc, SamplingAccountingError)
                                    else sampling_diagnostics(xiv1_sampler_receipt, interval_ms=25)
                                )
                        hierarchy_cleanup = cleanup_hierarchy(hierarchy_root, child_dir) if hierarchy_root is not None else {
                            "producer_removed": False, "trial_root_removed": False,
                            "errors": ["trial root unavailable"],
                        }
                        cleanup_info["hierarchy_cleanup"] = hierarchy_cleanup
                        if (not hierarchy_cleanup.get("producer_removed")
                                or not hierarchy_cleanup.get("trial_root_removed")
                                or hierarchy_cleanup.get("errors")):
                            cleanup_info["cleanup_confirmed"] = False
                    else:
                        try:
                            child_dir.rmdir()
                        except OSError:
                            pass

                    raw_payload: dict[str, Any] | None = None
                    if is_expensive_arm:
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
                            "cleanup": cleanup_info,
                            "placement": placement_info,
                            "raw_producer_json": raw_payload,
                            "frontier_xiv1_cgroup_v2": xiv1_accounting,
                            "frontier_xiv1_sampler_receipt": xiv1_sampler_receipt,
                            "stdout": stdout,
                            "stderr": stderr,
                        },
                    )

                    ver_cpu_0 = _rusage_children_ms()
                    if item["engine"] == "firecracker":
                        indep_receipt = _verify_ext4_debugfs(
                            fc_final_disk,
                            trial_id=tid,
                            engine="firecracker",
                            guest_rel_path="/workspace/final_state.txt",
                            input_disk_sha256=pinned_identities.get("agent_ext4_sha256"),
                        )
                        ver_cpu_ms, ver_cpu_status = _checked_delta_ms(ver_cpu_0, _rusage_children_ms())
                    elif is_expensive_arm and expensive_retain_work_disk:
                        indep_receipt = _verify_ext4_debugfs(
                            exp_final_disk,
                            trial_id=tid,
                            engine=item["engine"],
                            guest_rel_path="/workspace/final_state.txt",
                            input_disk_sha256=pinned_identities.get("agent_ext4_sha256"),
                        )
                        ver_cpu_ms, ver_cpu_status = _checked_delta_ms(ver_cpu_0, _rusage_children_ms())
                    else:
                        indep_receipt = None
                        ver_cpu_ms, ver_cpu_status = None, "UNAVAILABLE_FROZEN_BINARY"

                    t_tear = time.monotonic()
                    tear_cpu_0 = _rusage_self_ms()
                    for p_rm in (fc_final_disk, exp_final_disk, trial_disk):
                        try:
                            if p_rm.exists():
                                p_rm.unlink()
                        except OSError:
                            pass
                    outer_teardown_ms = round((time.monotonic() - t_tear) * 1000.0, 3)
                    tear_cpu_ms, tear_cpu_status = _checked_delta_ms(tear_cpu_0, _rusage_self_ms())
                    end_to_end_trial_wall_ms = round((time.monotonic() - t_trial_start) * 1000.0, 3)

                    lifecycle_acct = {
                        "outer_preparation_and_clone": {
                            "scope": "outer_runner_process",
                            "wall_ms": round(disk_clone_ms, 3),
                            "cpu_ms": clone_cpu_ms,
                            "cpu_status": clone_cpu_status,
                            "io_read_bytes": clone_io_read,
                            "io_write_bytes": clone_io_write,
                            "io_status": clone_io_status,
                            "memory_peak_bytes": None,
                            "memory_status": "UNAVAILABLE_SHARED_RUNNER_PROCESS",
                        },
                        "producer_subprocess_tree": {
                            "scope": "producer_subprocess_tree_cgroup_v2",
                            "wall_ms": round(wall_ms, 3),
                            "cpu_ms": cg_counters.get("trial_host_cpu_ms"),
                            "cpu_user_ms": cg_counters.get("trial_cpu_user_ms"),
                            "cpu_sys_ms": cg_counters.get("trial_cpu_sys_ms"),
                            "memory_peak_bytes": cg_counters.get("cgroup_memory_peak_bytes"),
                            "memory_accounting_methodology": cg_counters.get("memory_accounting_methodology"),
                            "memory_peak_is_residency_time": False,
                            "memory_residency_byte_seconds": None,
                            "memory_residency_status": "UNAVAILABLE_NOT_SAMPLED",
                            "io_read_bytes": cg_counters.get("trial_io_read_bytes"),
                            "io_write_bytes": cg_counters.get("trial_io_write_bytes"),
                        },
                        "outer_independent_verification": {
                            "scope": "outer_runner_debugfs_subprocess",
                            "wall_ms": indep_receipt["elapsed_ms"] if indep_receipt else None,
                            "cpu_ms": ver_cpu_ms,
                            "cpu_status": ver_cpu_status,
                            "io_read_bytes": None,
                            "io_write_bytes": None,
                            "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP",
                            "status": indep_receipt["status"] if indep_receipt else "UNAVAILABLE_FROZEN_BINARY",
                        },
                        "outer_teardown_and_cleanup": {
                            "scope": "outer_runner_process",
                            "wall_ms": round(outer_teardown_ms + float(cleanup_info.get("cleanup_elapsed_ms") or 0.0), 3),
                            "cpu_ms": tear_cpu_ms,
                            "cpu_status": tear_cpu_status,
                            "io_read_bytes": None,
                            "io_write_bytes": None,
                            "io_status": "UNAVAILABLE_OUTSIDE_TRIAL_CGROUP",
                        },
                        "accounting_completeness": {
                            "all_scopes_complete": False,
                            "producer_cgroup_complete": bool(cg_counters.get("accounting_complete")),
                            "unmeasured_terms": [
                                "useful_work_cpu_ms",
                                "useful_work_io_bytes",
                                "memory_residency_byte_seconds",
                                "outer_preparation_memory_peak_bytes",
                                "outer_independent_verification_io_bytes",
                                "outer_teardown_io_bytes",
                            ],
                        },
                        "composite_cost_usd": None,
                        "composite_cost_status": "FORBIDDEN_NO_OVERLAPPING_PEAK_PRICING",
                    }

                    trial_record = map_raw_producer_to_trial(
                        item,
                        raw_payload,
                        exit_code=rc,
                        timed_out=timed_out,
                        disk_clone_ms=disk_clone_ms,
                        runner_subprocess_wall_ms=wall_ms,
                        cgroup_verification=cg_ver,
                        cgroup_counters=cg_counters,
                        competitive=strict_mode,
                        independent_persistence_receipt=indep_receipt,
                        lifecycle_accounting=lifecycle_acct,
                        end_to_end_trial_wall_ms=end_to_end_trial_wall_ms,
                    )
                    if frontier_xiv1_cgroup:
                        trial_record["cgroup_v2"] = xiv1_accounting
                        trial_record["frontier_xiv1_sampler_receipt"] = xiv1_sampler_receipt
                        trial_record["phase_durations_ms"] = {
                            field: raw_payload.get(field)
                            for field in REQUIRED_TIMING_PHASES
                        } if isinstance(raw_payload, dict) else None
                        if xiv1_accounting is not None:
                            root_metrics = xiv1_accounting["trial_root"]
                            producer_metrics = xiv1_accounting["nested_producer"]
                            sampling_metrics = xiv1_accounting["sampling_diagnostics"]
                            trial_record["frontier_xiv1_metrics"] = {
                                "xiv1_trial_root_cpu_ms": root_metrics["cpu_usage_usec"] / 1000.0,
                                "xiv1_producer_cpu_ms": producer_metrics["producer_cpu_usage_usec"] / 1000.0,
                                "xiv1_trial_root_memory_peak_bytes": root_metrics["memory_peak_bytes"],
                                "xiv1_producer_memory_peak_bytes": producer_metrics["producer_memory_peak_bytes"],
                                "xiv1_trial_root_memory_residency_mib_s": root_metrics["memory_residency_mib_s"],
                                "xiv1_producer_memory_residency_mib_s": producer_metrics["producer_memory_residency_mib_s"],
                                "xiv1_trial_root_io_read_bytes": root_metrics["io_read_bytes"],
                                "xiv1_trial_root_io_write_bytes": root_metrics["io_write_bytes"],
                                "xiv1_producer_io_read_bytes": producer_metrics["producer_io_read_bytes"],
                                "xiv1_producer_io_write_bytes": producer_metrics["producer_io_write_bytes"],
                                "xiv1_memory_sample_coverage_ratio": root_metrics["memory_sample_coverage_ratio"],
                                "xiv1_producer_memory_sample_coverage_ratio": sampling_metrics["producer_memory_sample_coverage_ratio"],
                                "xiv1_memory_sampling_overhead_ms": root_metrics["memory_sampling_overhead_ms"],
                                "xiv1_sampling_overhead_ratio": sampling_metrics["sampling_overhead_ratio"],
                                "xiv1_sampling_observer_wall_ms": sampling_metrics["observer_wall_duration_ms"],
                                "xiv1_sampling_sample_count": sampling_metrics["sample_count"],
                            }
                            lifecycle = trial_record.get("lifecycle_accounting") or {}
                            producer_scope = lifecycle.get("producer_subprocess_tree")
                            if isinstance(producer_scope, dict):
                                producer_scope.update({
                                    "memory_residency_byte_seconds": producer_metrics["producer_memory_residency_mib_s"] * 1024 * 1024,
                                    "memory_residency_status": "MEASURED_CGROUP_V2_MEMORY_CURRENT_TRAPEZOID",
                                    "memory_sample_coverage_ratio": sampling_metrics["producer_memory_sample_coverage_ratio"],
                                    "memory_sampling_overhead_ms": root_metrics["memory_sampling_overhead_ms"],
                                })
                    trial_record["cleanup"] = cleanup_info
                    trial_record["placement"] = placement_info
                    if is_expensive_arm:
                        arm_identity = (pinned_identities.get("arm_identities") or {}).get(item["engine"], {})
                        trial_record["executable_binding"] = {
                            "binary_path": str(selected_expensive_bin) if selected_expensive_bin else None,
                            "binary_sha256": actual_sha if three_arm_mode else arm_identity.get("binary_sha256", pinned_identities.get("expensive_binary_sha256")),
                            "instrumentation_commit": arm_identity.get("source_instrumentation_commit", arm_identity.get("source_commit")),
                            "identity": arm_identity,
                            "config_id": item.get("config_id"),
                            "environment": runtime_environment_binding if three_arm_mode else item.get("environment"),
                            "retain_work_disk_env_set": bool(expensive_retain_work_disk),
                        }
                        if not three_arm_mode:
                            trial_record["executable_binding"]["frozen_engine_commit"] = pinned_identities.get("expensive_commit")
                    else:
                        trial_record["executable_binding"] = {
                            "binary_path": str(firecracker_bin) if firecracker_bin else None,
                            "binary_sha256": actual_sha if three_arm_mode else sha256_file(firecracker_bin) if firecracker_bin else None,
                            "firecracker_version": pinned_identities.get("firecracker_version"),
                            "identity": (pinned_identities.get("arm_identities") or {}).get(item["engine"], {}),
                            "config_id": item.get("config_id"),
                            "environment": runtime_environment_binding if three_arm_mode else item.get("environment"),
                            "retain_work_disk_flag_set": True,
                        }
                    if diag_samples is not None:
                        trial_record["diagnostic_memory_stat_samples"] = diag_samples
                        trial_record["diagnostic_memory_stat_summary"] = _summarize_diagnostic_memory_samples(diag_samples)
                    place_ms = float(placement_info.get("placement_elapsed_ms") or 0.0)
                    clean_ms = float(cleanup_info.get("cleanup_elapsed_ms") or 0.0)
                    trial_record.setdefault("timing", {})
                    if isinstance(trial_record["timing"], dict):
                        trial_record["timing"]["runner_placement_ms"] = round(place_ms, 3)
                        trial_record["timing"]["runner_cleanup_ms"] = round(clean_ms, 3)
                        trial_record["timing"]["runner_startup_overhead_ms"] = round(disk_clone_ms + place_ms, 3)
                    if not placement_info.get("placed"):
                        trial_record["trial_execution_state"] = "STARTUP_FAILED"
                        trial_record["status"] = "INCOMPLETE_HOLD"
                        trial_record["failure_reason"] = (
                            f"CGROUP_PLACEMENT_FAILED: {placement_info.get('error_detail')}"
                        )
                        bundle["startup_error"] = {
                            "stage": "trial_launch",
                            "trial_id": tid,
                            "errno": placement_info.get("final_errno") or placement_info.get("direct_errno"),
                            "errno_name": placement_info.get("final_errno_name") or placement_info.get("direct_errno_name"),
                            "direct_errno": placement_info.get("direct_errno"),
                            "direct_errno_name": placement_info.get("direct_errno_name"),
                            "message": placement_info.get("error_detail"),
                        }
                        stopped_early_status = "INCOMPLETE_HOLD"
                    elif not cleanup_info.get("cleanup_confirmed"):
                        trial_record["trial_execution_state"] = "EXECUTED"
                        hold_msg = (
                            f"TRIAL_CLEANUP_NOT_CONFIRMED: {tid} remaining_pids={cleanup_info.get('remaining_pids')} "
                            f"read_error={cleanup_info.get('cgroup_read_error')}"
                        )
                        trial_record["status"] = "INCOMPLETE_HOLD"
                        trial_record["failure_reason"] = hold_msg
                        bundle["cleanup_hold_reason"] = hold_msg
                        stopped_early_status = "INCOMPLETE_HOLD"
                    else:
                        trial_record["trial_execution_state"] = "EXECUTED"

        if frontier_xiv1_cgroup and trial_record.get("status") == "COMPLETED":
            verification = trial_record.get("verification") if isinstance(trial_record.get("verification"), dict) else {}
            binding = trial_record.get("executable_binding") if isinstance(trial_record.get("executable_binding"), dict) else {}
            xiv_receipt = {
                "trial_id": trial_record.get("trial_id"),
                "arm": trial_record.get("engine"),
                "status": "completed",
                "exit_code": trial_record.get("exit_code"),
                "cleanup_verified": (trial_record.get("cleanup") or {}).get("cleanup_confirmed") is True,
                "binary_binding_verified": bool(binding.get("binary_sha256")) and binding.get("binary_sha256") == (binding.get("identity") or {}).get("binary_sha256"),
                "retained_disk_verified": (verification.get("host_disk_persistence_verification") or {}).get("runner_post_trial_debugfs_verified") is True,
                "phase_durations_ms": trial_record.get("phase_durations_ms"),
                "cgroup_v2": trial_record.get("cgroup_v2"),
            }
            xiv_validation = validate_xiv1_trial_receipt(xiv_receipt, XIV1_CONTRACT)
            trial_record["frontier_xiv1_validation"] = {
                "qualified": xiv_validation.qualified,
                "complete_economics_qualified": xiv_validation.complete_economics_qualified,
                "errors": xiv_validation.errors,
                "summary": xiv_validation.summary,
            }
            if not xiv_validation.qualified:
                trial_record["status"] = "INCOMPLETE_HOLD"
                trial_record["failure_reason"] = "FRONTIER_XIV1_VALIDATION_FAILED: " + "; ".join(xiv_validation.errors)
                stopped_early_status = "INCOMPLETE_HOLD"

        bundle["trials"][idx] = trial_record
        _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
        if stopped_early_status == "INCOMPLETE_HOLD":
            break

    any_hold = any(t["status"] == "INCOMPLETE_HOLD" for t in bundle["trials"])
    if stopped_early_status is not None:
        bundle["session_status"] = stopped_early_status
    else:
        bundle["session_status"] = "INCOMPLETE_HOLD" if any_hold else "FINISHED"
    bundle["session_finished_at_utc"] = utc_now_iso()
    report = _update_checkpoint(output_dir, bundle, competitive=competitive, stage1_qualification=stage1_qualification)
    return bundle, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Frontier XIII.1 benchmark runner with XII v2 evidence contracts.")
    parser.add_argument("--inputs", type=Path, required=True, help="Directory with fetched handoff inputs + agent.ext4")
    parser.add_argument("--assets", type=Path, required=True, help="Directory with fetched vmlinux + firecracker")
    parser.add_argument("--fixture-evidence", type=Path, required=True, help="Directory with fixture-packages.json & fixture.sha256")
    parser.add_argument("--out", type=Path, required=True, help="Output directory for schedule, bundle, summary, and raw trials")
    parser.add_argument("--pairs", type=int, default=DEFAULT_PAIRS)
    parser.add_argument("--competitive", action="store_true", help="Require strict cgroup v2 accounting; diagnostic results remain noncompetitive.")
    parser.add_argument(
        "--stage1-qualification",
        action="store_true",
        help="Legacy paired-runner option; incompatible with the versioned three-arm stages.",
    )
    parser.add_argument(
        "--expensive-bin",
        type=Path,
        default=None,
        help="Path to pinned instrumented coding_agent_eval executable (required for --competitive and --stage1-qualification).",
    )
    parser.add_argument(
        "--expensive-binary-sha256",
        type=str,
        default=None,
        help="Pinned 64-char lowercase hex SHA-256 digest for --expensive-bin.",
    )
    parser.add_argument(
        "--expensive-instrumentation-commit",
        type=str,
        default=None,
        help="Pinned 40-char lowercase hex instrumentation commit (must be distinct from frozen engine commit).",
    )
    parser.add_argument(
        "--expensive-retain-work-disk",
        action="store_true",
        help="Activate EXPENSIVE_RETAIN_WORK_DISK so the runner performs independent host debugfs verification.",
    )
    parser.add_argument(
        "--diagnostic-mode",
        action="store_true",
        help="Run the isolated, noncompetitive Frontier XIII.1 profiling diagnostic stage.",
    )
    parser.add_argument(
        "--diagnostic-memory-stat-interval-ms",
        type=int,
        default=None,
        help="Required cgroup v2 memory.stat sampling interval for the diagnostic stage (>= 10 ms); forbidden otherwise.",
    )
    parser.add_argument("--three-arm", action="store_true", help="Use the versioned A/B/C stage contract.")
    parser.add_argument("--frontier-xiv1-cgroup", action="store_true", help="Require hierarchical trial-root/producer cgroup accounting and memory residency sampling.")
    parser.add_argument("--qualification-stage", choices=("stage1", "primary", "diagnostic"), default=None)
    parser.add_argument("--original-expensive-bin", type=Path, default=None)
    parser.add_argument("--optimized-expensive-bin", type=Path, default=None)
    parser.add_argument("--diagnostic-baseline-bin", type=Path, default=None)
    parser.add_argument("--cgroup-parent", type=Path, default=DEFAULT_CGROUP_PARENT)
    parser.add_argument("--trial-timeout-s", type=int, default=DEFAULT_TRIAL_TIMEOUT_S)
    parser.add_argument(
        "--session-budget-s",
        type=int,
        default=DEFAULT_SESSION_BUDGET_S,
        help="Total wall-clock budget for trial loop before stopping cleanly to reserve artifact upload time.",
    )
    parser.add_argument(
        "--upload-reserve-s",
        type=int,
        default=DEFAULT_UPLOAD_RESERVE_S,
        help="Reserved seconds recorded for final validation and artifact upload.",
    )
    args = parser.parse_args(argv)

    from handoff import CFG, PERF, checked, unpack  # noqa: E402
    from matched_v2 import unpack_fixture  # noqa: E402

    if args.competitive and args.stage1_qualification:
        raise ValueError("cannot combine --competitive with --stage1-qualification")
    if (args.competitive or args.stage1_qualification) and args.diagnostic_mode and not args.three_arm:
        raise ValueError("cannot combine --diagnostic-mode with --competitive or --stage1-qualification")
    if args.diagnostic_memory_stat_interval_ms is not None and not args.diagnostic_mode:
        raise ValueError("--diagnostic-memory-stat-interval-ms requires --diagnostic-mode")
    if args.stage1_qualification and args.pairs != 1:
        raise ValueError(f"--stage1-qualification requires --pairs 1, got --pairs {args.pairs}")
    if args.competitive and args.pairs != DEFAULT_PAIRS and not args.three_arm:
        raise ValueError(f"--competitive requires --pairs {DEFAULT_PAIRS}, got --pairs {args.pairs}")
    if args.three_arm:
        if not args.frontier_xiv1_cgroup:
            raise ValueError("Frontier XIV.1 three-arm runs require --frontier-xiv1-cgroup")
        stage_triplets = {"stage1": 1, "primary": 18, "diagnostic": 3}
        if args.qualification_stage not in stage_triplets:
            raise ValueError("--three-arm requires --qualification-stage")
        if args.pairs != stage_triplets[args.qualification_stage]:
            raise ValueError(f"{args.qualification_stage} requires {stage_triplets[args.qualification_stage]} triplets")
        if not args.competitive:
            raise ValueError("--three-arm requires strict --competitive accounting")
        if args.diagnostic_mode != (args.qualification_stage == "diagnostic"):
            raise ValueError("diagnostic mode must match the isolated diagnostic stage")
        if args.stage1_qualification:
            raise ValueError("use --qualification-stage stage1, not legacy --stage1-qualification, for three arms")
        if args.qualification_stage == "diagnostic":
            if args.original_expensive_bin:
                raise ValueError("diagnostic stage does not accept the primary --original-expensive-bin")
            if not args.diagnostic_baseline_bin or not args.optimized_expensive_bin:
                raise ValueError("diagnostic stage requires --diagnostic-baseline-bin and --optimized-expensive-bin")
            if args.diagnostic_memory_stat_interval_ms is None or args.diagnostic_memory_stat_interval_ms < 10:
                raise ValueError("diagnostic stage requires --diagnostic-memory-stat-interval-ms >= 10")
        elif args.diagnostic_baseline_bin:
            raise ValueError("Stage 1 and primary cannot accept --diagnostic-baseline-bin")
        elif not args.original_expensive_bin or not args.optimized_expensive_bin:
            raise ValueError("Stage 1 and primary require --original-expensive-bin and --optimized-expensive-bin")
        if args.qualification_stage != "diagnostic" and args.diagnostic_memory_stat_interval_ms is not None:
            raise ValueError("Stage 1 and primary cannot enable diagnostic memory sampling")
        if not args.expensive_retain_work_disk:
            raise ValueError("three-arm mode requires independent retained-disk persistence verification")
    elif (args.frontier_xiv1_cgroup or args.qualification_stage or args.original_expensive_bin or args.optimized_expensive_bin
          or args.diagnostic_baseline_bin):
        raise ValueError("three-arm arguments require --three-arm")

    inp = args.inputs.resolve()
    assets = args.assets.resolve()
    fix_ev = args.fixture_evidence.resolve()
    out = args.out.resolve()

    kernel = assets / "vmlinux"
    checked(kernel, CFG["benchmark_kernel_sha256"])
    firecracker_bin = assets / "firecracker"
    firecracker_binary_sha = None
    firecracker_archive_sha = None
    firecracker_reported_version = None
    if args.qualification_stage != "diagnostic":
        if not firecracker_bin.is_file():
            raise ValueError("missing pinned Firecracker binary")
        firecracker_binary_sha = sha256_file(firecracker_bin)
        if args.three_arm:
            provenance_path = assets / "inputs.json"
            archive_path = assets / "firecracker.tgz"
            if not provenance_path.is_file() or not archive_path.is_file():
                raise ValueError("missing Firecracker archive bytes or provenance assets/inputs.json")
            firecracker_provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
            firecracker_archive_sha = sha256_file(archive_path)
            firecracker_reported_version = firecracker_provenance.get("firecracker_version")
            verify_firecracker_identity(firecracker_archive_sha, firecracker_binary_sha, str(firecracker_reported_version or ""))
            if firecracker_provenance.get("firecracker_archive_sha256") != firecracker_archive_sha:
                raise ValueError("Firecracker provenance archive digest differs from archive bytes")
            if firecracker_provenance.get("firecracker_sha256") != firecracker_binary_sha:
                raise ValueError("Firecracker provenance executable digest differs from extracted bytes")

    def _unpack_frozen_expensive() -> Path:
        perf_dir = inp / "matched-perf"
        if not perf_dir.exists():
            unpack(inp / PERF, perf_dir, "performance")
        return perf_dir / "coding_agent_eval"

    arm_executables: dict[str, Path] | None = None
    if args.three_arm:
        stage = args.qualification_stage
        if stage == "diagnostic":
            baseline = args.diagnostic_baseline_bin.resolve() if args.diagnostic_baseline_bin else Path()
            optimized = args.optimized_expensive_bin.resolve() if args.optimized_expensive_bin else Path()
            arm_executables = {
                "profile_baseline": baseline,
                "optimized_physical_profiled": optimized,
                "optimized_auto_profiled": optimized,
            }
        else:
            arm_executables = {
                "expensive_original": args.original_expensive_bin.resolve() if args.original_expensive_bin else Path(),
                "expensive_optimized": args.optimized_expensive_bin.resolve() if args.optimized_expensive_bin else Path(),
            }
        stage_identities = identities_for_stage(stage)
        for arm, path in arm_executables.items():
            if not path.is_file() or not os.access(path, os.X_OK):
                raise ValueError(f"missing or non-executable binary for {arm}: {path}")
            actual_sha = sha256_file(path)
            if actual_sha != stage_identities[arm]["binary_sha256"]:
                raise ValueError(f"binary SHA-256 mismatch for {arm}: {actual_sha}")
        expensive_bin = arm_executables.get("expensive_optimized", arm_executables.get("optimized_physical_profiled"))
        expensive_bin_sha = sha256_file(expensive_bin) if expensive_bin else None
        instr_commit = None
        overhead_disclosure = {
            "arm_build_identities": stage_identities,
            "overhead_sources": ["per-arm work-disk copy mode", "profile-phase instrumentation where explicitly enabled"],
            "attribution_policy": "Each scheduled arm binds one executable identity and explicit environment; diagnostic results are noncompetitive.",
        }
    else:
        expensive_bin, expensive_bin_sha, instr_commit, overhead_disclosure = resolve_expensive_executable(
            inputs_dir=inp,
            frozen_engine_commit=CFG["engine_commit"],
            expensive_bin_arg=args.expensive_bin,
            expensive_binary_sha256_arg=args.expensive_binary_sha256,
            expensive_instrumentation_commit_arg=args.expensive_instrumentation_commit,
            expensive_retain_work_disk=args.expensive_retain_work_disk,
            competitive=args.competitive,
            stage1_qualification=args.stage1_qualification,
            unpack_frozen_fn=_unpack_frozen_expensive,
        )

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
    if args.qualification_stage != "diagnostic" and not fc_script.is_file():
        raise ValueError(f"missing Firecracker wrapper: {fc_script}")

    pinned: dict[str, Any] = {
        "kernel_sha256": sha256_file(kernel),
        "initramfs_sha256": sha256_file(initramfs),
        "agent_ext4_sha256": expected_disk_sha,
        "repo_tar_sha256": repo_tar_sha,
    }
    if args.three_arm:
        pinned["arm_identities"] = identities_for_stage(args.qualification_stage)
        if args.qualification_stage != "diagnostic":
            pinned.update({
                "firecracker_version": THREE_ARM_IDENTITIES["firecracker"]["version"],
                "firecracker_archive_sha256": firecracker_archive_sha,
                "firecracker_binary_sha256": firecracker_binary_sha,
                "firecracker_reported_version": firecracker_reported_version,
            })
    else:
        pinned.update({
            "expensive_commit": CFG["engine_commit"],
            "expensive_tree": CFG["source_tree"],
            "expensive_binary_sha256": expensive_bin_sha,
            "firecracker_version": "v1.18.0",
            "firecracker_archive_sha256": firecracker_archive_sha,
            "firecracker_binary_sha256": firecracker_binary_sha,
            "firecracker_reported_version": firecracker_reported_version,
        })
    if instr_commit is not None:
        pinned["expensive_instrumentation_commit"] = instr_commit

    schedule_override = build_three_arm_schedule(args.pairs, stage=args.qualification_stage) if args.three_arm else None
    bundle, report = run_session(
        output_dir=out,
        pairs=args.pairs,
        competitive=args.competitive,
        stage1_qualification=args.stage1_qualification,
        cgroup_parent=args.cgroup_parent,
        pinned_identities=pinned,
        agent_ext4=agent_disk,
        expensive_bin=expensive_bin,
        firecracker_script=fc_script,
        firecracker_bin=firecracker_bin,
        kernel_path=kernel,
        initramfs_path=initramfs,
        trial_timeout_s=args.trial_timeout_s,
        session_budget_s=args.session_budget_s,
        upload_reserve_s=args.upload_reserve_s,
        expensive_retain_work_disk=args.expensive_retain_work_disk,
        diagnostic_mode=args.diagnostic_mode,
        diagnostic_memory_stat_interval_ms=args.diagnostic_memory_stat_interval_ms,
        instrumentation_overhead_disclosure=overhead_disclosure,
        three_arm_mode=args.three_arm,
        qualification_stage=args.qualification_stage,
        schedule_override=schedule_override,
        arm_executables=arm_executables,
        frontier_xiv1_cgroup=args.frontier_xiv1_cgroup,
    )
    if bundle.get("session_status") in ("INCOMPLETE_HOLD", "DEADLINE_RESERVE_STOP"):
        return 2
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
