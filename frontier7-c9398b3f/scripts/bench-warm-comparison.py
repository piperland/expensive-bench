#!/usr/bin/env python3
"""
Matched Warm-Snapshot & Stateful Coding-Agent Comparison Harness
(Expensive vs Firecracker — EXP-VII-08 / EXP-VII-12 / EXP-VII-14..17).

Schema Version 4:
1. EXP-VII-14 (Competitive Memory Measurement Validity):
   - Separates diagnostic periodic PSS sampling from qualified controlled
     resident-memory capacity measurements.
   - Requires full-cohort complete passes (>= required_full_cohort_processes)
     before diagnostic sampling can ever be marked capacity-valid; supervisor-only
     or smaller-cohort passes never establish full-population capacity validity.
   - Compares Expensive and Firecracker memory ONLY when both engines report
     valid capacity measurements under equivalent cohort size, measurement phase,
     process scope, and accounting methodology; otherwise omits the ratio with
     an explicit reason.

2. EXP-VII-15 (Comparison Fixture Provenance):
   - Computes and reports SHA-256 and byte sizes of kernel, initramfs, and disk.
   - Validates optional `--fixture-manifest` JSON (e.g. fixtures/comparison-fixture-v1.manifest.json).
   - Rejects historical pinned KVM qualification initramfs (1b66f975...) for
     Firecracker warm-clone comparison and rejects minimal warm-clone disks for
     coding-agent comparison.

3. EXP-VII-16 (Coding-Agent Qualification Integrity):
   - Validates complete expected 5-step sequence, individual step ok == True,
     host_disk_persisted == True, cleanup invariants (fd_after <= fd_before,
     destroy_ms >= 0, peak_rss_kib > 0), and all required report fields for
     both engines — not merely process exit 0 and parseable JSON.

4. EXP-VII-17 (Equivalent Lifecycle Instrumentation):
   - Measures guest-observable readiness independently of host-side restore.
   - Uses 7 identical phase boundaries for both engines and distinguishes
     phase-specific latency from cumulative latency.
   - Uses identical statistical estimators (median, mean, p95, min, max) and
     comparable denominators (passed_workers) for both engines.
   - Keeps controlled resident-memory experiments separate from latency and
     whole-experiment performance comparisons.
"""

import argparse
import concurrent.futures
import errno
import hashlib
import http.client
import json
import math
import os
import resource
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SCHEMA_VERSION = 5

FC_CMDLINE = (
    "console=ttyS0,115200n8 quiet loglevel=0 reboot=k panic=1 "
    "pci=off nomodules random.trust_cpu=on expensive.mode=agent_fc"
)

# Pinned historical KVM qualification fixtures (preserved untouched in KVM qual archives)
HISTORICAL_KVM_QUAL_INITRAMFS_SHA256 = (
    "1b66f9750c63f11d3eda4a59128413af92c955684b14b95e6c9a306332445494"
)
HISTORICAL_KVM_QUAL_DISK_SHA256 = (
    "f636ad177d2436b4c1f375a40a8bb63e6117d523dacd7aeba59e53ac39465ab4"
)

# Separately versioned comparison fixture v1 (expensive-comparison-warm-v1)
COMPARISON_V1_INITRAMFS_SHA256 = (
    "a7ae7af2dd5df7df0c92d07a9c14917166d529a35837f8d0141900ccc81f4726"
)
COMPARISON_V1_DISK_SHA256 = (
    "b5e4f4a6c9dad990f29076b46d5281f4c7df37e3d367bfe2a2fb8cb8d1bb74e0"
)

MINIMAL_WARM_DISK_SHA256S = {
    HISTORICAL_KVM_QUAL_DISK_SHA256,
    COMPARISON_V1_DISK_SHA256,
}

# Exact producer measurement contract identifiers (EXP-VII-14 / EXP-VII-19)
# NEVER substitute or collapse distinct producer methodologies into synthetic matching labels.
CONTROLLED_RESIDENT_PHASE = "controlled_simultaneous_resident_barrier"
EXPENSIVE_CONTROLLED_METHODOLOGY = "cooperative_preopened_proc_self_smaps_rollup_3phase_barrier"
FIRECRACKER_CONTROLLED_METHODOLOGY = "external_proc_smaps_rollup_simultaneous_barrier"
ACCOUNTING_METHOD_DIAGNOSTIC_SAMPLED_PSS = "periodic_diagnostic_sampling_smaps_rollup_pss"
PROCESS_SCOPE_SUPERVISOR_AND_ALL_WORKERS = "supervisor_plus_all_live_workers"


def _is_finite_number(val: Any) -> bool:
    """True iff val is an int/float (not bool) and finite (not NaN/Inf/-Inf)."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _is_non_negative_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0

# Coding-agent expected step contract (EXP-VII-16)
CODING_AGENT_EXPECTED_STEPS = [
    "extract_repo",
    "compile_and_initial_test",
    "edit_recompile_verify",
    "restored_first_cmd",
    "followup_verify",
]

CODING_AGENT_REQUIRED_FIELDS = [
    "runtime",
    "memory_mib",
    "vcpus",
    "provision_to_ready_ms",
    "extract_ms",
    "compile_and_initial_test_ms",
    "edit_recompile_and_verify_ms",
    "simulated_model_idle_ms",
    "snapshot_create_ms",
    "snapshot_manifest_bytes",
    "snapshot_memory_bytes",
    "restore_ms",
    "restore_to_first_cmd_ms",
    "followup_verify_ms",
    "destroy_ms",
    "total_wall_ms",
    "peak_rss_kib",
    "host_disk_persisted",
    "steps",
]

CODING_AGENT_EXPENSIVE_EXTRA_FIELDS = [
    "snapshot_memory_allocated_bytes",
    "fd_before",
    "fd_after",
    "rss_after_destroy_kib",
    "cpu_user_ms",
    "cpu_sys_ms",
]

CODING_AGENT_NUMERIC_NON_NEG_FIELDS = [
    "provision_to_ready_ms",
    "extract_ms",
    "compile_and_initial_test_ms",
    "edit_recompile_and_verify_ms",
    "simulated_model_idle_ms",
    "snapshot_create_ms",
    "snapshot_manifest_bytes",
    "snapshot_memory_bytes",
    "restore_ms",
    "restore_to_first_cmd_ms",
    "followup_verify_ms",
    "destroy_ms",
    "total_wall_ms",
    "peak_rss_kib",
]


def compute_stats(values: List[float]) -> Dict[str, Any]:
    """Identical statistical estimator for both engines (EXP-VII-17 / EXP-VII-21).
    Never emits empty stats as qualified results or substitutes zero for missing data.
    """
    finite_vals = [float(v) for v in values if _is_finite_number(v) and float(v) >= 0.0]
    if not finite_vals or len(finite_vals) != len(values):
        return {
            "status": "unavailable",
            "count": 0,
            "median_us": None,
            "mean_us": None,
            "p95_us": None,
            "min_us": None,
            "max_us": None,
        }
    s = sorted(finite_vals)
    n = len(s)
    mid = n // 2
    median = (s[mid - 1] + s[mid]) / 2.0 if n % 2 == 0 else s[mid]
    mean = sum(s) / float(n)
    p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
    return {
        "status": "available",
        "count": n,
        "median_us": round(median, 3),
        "mean_us": round(mean, 3),
        "p95_us": round(s[p95_idx], 3),
        "min_us": round(s[0], 3),
        "max_us": round(s[-1], 3),
    }


def compute_file_identity(path: Path) -> Dict[str, Any]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return {
        "path": str(path),
        "filename": path.name,
        "size_bytes": size,
        "sha256": h.hexdigest(),
    }


def validate_fixture_provenance(
    workload: str,
    kernel_path: Path,
    initramfs_path: Path,
    disk_path: Path,
    manifest_path: Optional[Path] = None,
) -> Tuple[bool, Dict[str, Any], Optional[str]]:
    """
    EXP-VII-15: Verify supplied fixture identities, role separation, and optional manifest.
    Returns (compatible, fixture_identities, incompatibility_reason).
    """
    kernel_id = compute_file_identity(kernel_path)
    initramfs_id = compute_file_identity(initramfs_path)
    disk_id = compute_file_identity(disk_path)

    detected_role = "custom_unmanifested"
    if (
        initramfs_id["sha256"] == HISTORICAL_KVM_QUAL_INITRAMFS_SHA256
        and disk_id["sha256"] == HISTORICAL_KVM_QUAL_DISK_SHA256
    ):
        detected_role = "historical_kvm_qualification"
    elif (
        initramfs_id["sha256"] == COMPARISON_V1_INITRAMFS_SHA256
        and disk_id["sha256"] == COMPARISON_V1_DISK_SHA256
    ):
        detected_role = "minimal_warm_comparison_v1"
    elif workload == "coding-agent" and disk_id["sha256"] not in MINIMAL_WARM_DISK_SHA256S:
        detected_role = "coding_agent_comparison"

    identities: Dict[str, Any] = {
        "workload": workload,
        "detected_fixture_role": detected_role,
        "manifest_path": str(manifest_path) if manifest_path else None,
        "manifest_fixture_id": None,
        "manifest_verified": False,
        "kernel": kernel_id,
        "initramfs": initramfs_id,
        "disk": disk_id,
    }

    # Explicit role-separation guardrails
    if workload == "warm-clone" and initramfs_id["sha256"] == HISTORICAL_KVM_QUAL_INITRAMFS_SHA256:
        return (
            False,
            identities,
            (
                "incompatible_fixture_role: historical pinned KVM qualification initramfs "
                f"({HISTORICAL_KVM_QUAL_INITRAMFS_SHA256[:12]}...) lacks native agent_fc "
                "PING/WRITE_DISK/READ_DISK protocol; supply separately versioned "
                "expensive-comparison-warm-v1 fixture"
            ),
        )

    if workload == "coding-agent" and disk_id["sha256"] in MINIMAL_WARM_DISK_SHA256S:
        return (
            False,
            identities,
            (
                "incompatible_fixture_role: minimal 16 MiB warm-comparison disk "
                f"({disk_id['sha256'][:12]}...) lacks full Linux userspace (/mnt/bin/sh and C toolchain) "
                "required for coding-agent qualification; supply dedicated coding-agent disk"
            ),
        )

    if manifest_path is not None:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return False, identities, f"fixture_manifest_unreadable: {exc}"

        identities["manifest_fixture_id"] = manifest.get("fixture_id")
        identities["manifest_fixture_role"] = manifest.get("fixture_role")

        compat = manifest.get("compatible_workloads", [])
        if workload not in compat:
            return (
                False,
                identities,
                (
                    f"fixture_manifest_workload_mismatch: fixture '{manifest.get('fixture_id')}' "
                    f"(role='{manifest.get('fixture_role')}') is compatible with {compat}, "
                    f"not workload '{workload}'"
                ),
            )

        artifacts = manifest.get("artifacts", {})
        for key, actual in (("initramfs", initramfs_id), ("disk", disk_id)):
            expected = artifacts.get(key)
            if not isinstance(expected, dict):
                return False, identities, f"fixture_manifest_missing_artifact: {key}"
            if expected.get("sha256") != actual["sha256"]:
                return (
                    False,
                    identities,
                    (
                        f"fixture_manifest_sha256_mismatch ({key}): "
                        f"expected {expected.get('sha256')}, got {actual['sha256']}"
                    ),
                )
            if int(expected.get("size_bytes", -1)) != actual["size_bytes"]:
                return (
                    False,
                    identities,
                    (
                        f"fixture_manifest_size_mismatch ({key}): "
                        f"expected {expected.get('size_bytes')}, got {actual['size_bytes']}"
                    ),
                )

        identities["manifest_verified"] = True

    return True, identities, None


def validate_coding_agent_report(report: Any, engine_name: str) -> Tuple[bool, List[str]]:
    """
    EXP-VII-16 / EXP-VII-20: Strict qualification integrity validation matching the real
    producers (`coding_agent_eval.rs` and `scripts/run-coding-agent-firecracker.py`).
    Both real producers serialize the step identifier under `step` (NOT `name`).
    Rejects malformed, incomplete, unsuccessful, and non-finite measurement evidence.
    """
    errors: List[str] = []
    if not isinstance(report, dict):
        return False, ["report_not_a_json_object"]

    for field in CODING_AGENT_REQUIRED_FIELDS:
        if field not in report or report[field] is None:
            errors.append(f"missing_required_field:{field}")

    if engine_name == "expensive":
        for field in CODING_AGENT_EXPENSIVE_EXTRA_FIELDS:
            if field not in report or report[field] is None:
                errors.append(f"missing_expensive_field:{field}")

    runtime = report.get("runtime")
    if not isinstance(runtime, str) or not runtime.strip():
        errors.append(f"invalid_runtime:{runtime}")
    if report.get("memory_mib") != 256 or isinstance(report.get("memory_mib"), bool):
        errors.append(f"unexpected_memory_mib:{report.get('memory_mib')}")
    if report.get("vcpus") != 1 or isinstance(report.get("vcpus"), bool):
        errors.append(f"unexpected_vcpus:{report.get('vcpus')}")
    if report.get("host_disk_persisted") is not True:
        errors.append("host_disk_persisted_not_true")

    for field in CODING_AGENT_NUMERIC_NON_NEG_FIELDS:
        val = report.get(field)
        if field in report and report[field] is not None:
            if not _is_finite_number(val) or float(val) < 0.0:
                errors.append(f"invalid_or_non_finite_metric:{field}={val}")

    for pos_field in ("peak_rss_kib", "snapshot_manifest_bytes", "snapshot_memory_bytes"):
        val = report.get(pos_field)
        if pos_field in report and report[pos_field] is not None:
            if not _is_finite_number(val) or float(val) <= 0.0:
                errors.append(f"invalid_non_positive_metric:{pos_field}={val}")

    if engine_name == "expensive":
        for field in ("snapshot_memory_allocated_bytes", "rss_after_destroy_kib", "cpu_user_ms", "cpu_sys_ms"):
            val = report.get(field)
            if field in report and report[field] is not None:
                if not _is_finite_number(val) or float(val) < 0.0:
                    errors.append(f"invalid_or_non_finite_expensive_metric:{field}={val}")
        fd_before = report.get("fd_before")
        fd_after = report.get("fd_after")
        if _is_non_negative_int(fd_before) and _is_non_negative_int(fd_after):
            if fd_after > fd_before:
                errors.append(f"fd_leak_detected:fd_after={fd_after}>fd_before={fd_before}")
        else:
            errors.append("invalid_fd_cleanup_counters")

    steps = report.get("steps")
    if not isinstance(steps, list):
        errors.append("steps_not_a_list")
    else:
        actual_names: List[Optional[str]] = []
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                errors.append(f"step_{idx}_not_object")
                actual_names.append(None)
                continue
            step_id = step.get("step")
            if not isinstance(step_id, str) or not step_id.strip():
                if "name" in step:
                    errors.append(f"step_{idx}_uses_legacy_name_key_instead_of_step")
                else:
                    errors.append(f"step_{idx}_missing_step_field")
                actual_names.append(None)
                continue
            actual_names.append(step_id)
            if step.get("ok") is not True:
                errors.append(f"step_failed:{step_id}")
            elapsed = step.get("elapsed_ms")
            if not _is_finite_number(elapsed) or float(elapsed) < 0.0:
                errors.append(f"step_invalid_elapsed_ms:{step_id}={elapsed}")
            if engine_name == "expensive" and not isinstance(step.get("output"), str):
                errors.append(f"step_missing_output_string:{step_id}")
        if actual_names != CODING_AGENT_EXPECTED_STEPS:
            errors.append(
                f"step_sequence_mismatch:expected={CODING_AGENT_EXPECTED_STEPS},actual={actual_names}"
            )

    return len(errors) == 0, errors


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 15.0):
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s


def fc_api(
    sock_path: str, method: str, path: str, body: Optional[Dict[str, Any]] = None
) -> Tuple[int, str]:
    conn = UnixHTTPConnection(sock_path, timeout=20.0)
    try:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()


def wait_for_socket(sock_path: str, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(sock_path):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(0.2)
                s.connect(sock_path)
                s.close()
                return
            except OSError:
                pass
        time.sleep(0.005)
    raise RuntimeError(
        f"Firecracker API socket did not become ready within {timeout_s}s: {sock_path}"
    )


def send_paced_serial(stdin_stream: Any, line: str) -> None:
    """Write serial command in 12-byte chunks with 2 ms pacing to prevent 16550A FIFO overrun."""
    data = (line.rstrip("\n") + "\n").encode("utf-8")
    for i in range(0, len(data), 12):
        stdin_stream.write(data[i : i + 12])
        stdin_stream.flush()
        if i + 12 < len(data):
            time.sleep(0.002)


def read_until_marker(fd: int, marker: bytes, timeout_s: float) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        remaining = max(0.01, deadline - time.monotonic())
        r, _, _ = select.select([fd], [], [], min(0.05, remaining))
        if not r:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf.extend(chunk)
        if marker in buf:
            return bytes(buf)
    raise TimeoutError(
        f"Timed out after {timeout_s}s waiting for {marker!r}; tail={bytes(buf[-400:])!r}"
    )


def copy_disk_cow_or_full(src: Path, dst: Path) -> bool:
    res = subprocess.run(
        ["cp", "--reflink=auto", str(src), str(dst)],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        return True
    shutil.copy2(src, dst)
    return False


def parse_smaps_pss(text: str) -> Tuple[str, Optional[int]]:
    for line in text.splitlines():
        if line.startswith("Pss:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return "observed", int(parts[1])
                except ValueError:
                    return "malformed", None
    return "malformed", None


def observe_proc_pss_kib(pid: int) -> Tuple[str, Optional[int]]:
    """Observe /proc/<pid>/smaps_rollup with explicit EXP-VII-07 error classification."""
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r", encoding="utf-8") as f:
            text = f.read()
        return parse_smaps_pss(text)
    except PermissionError:
        return "permission_denied", None
    except FileNotFoundError:
        return "exited", None
    except ProcessLookupError:
        return "exited", None
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "permission_denied", None
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return "exited", None
        return "unavailable", None


def read_proc_cpu_ms(pid: int) -> Optional[float]:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            content = f.read()
        rparen = content.rfind(")")
        if rparen == -1:
            return None
        fields = content[rparen + 2 :].split()
        utime = int(fields[11])
        stime = int(fields[12])
        ticks = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        return ((utime + stime) / float(ticks)) * 1000.0
    except (OSError, IndexError, ValueError):
        return None


def capture_rusage_cpu_ms(who: int) -> float:
    ru = resource.getrusage(who)
    return (ru.ru_utime + ru.ru_stime) * 1000.0


def capture_workload_cgroup_memory() -> Dict[str, Any]:
    candidates: List[Path] = []
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines():
            if line.startswith("0::"):
                rel = line[3:].strip().lstrip("/")
                if rel:
                    candidates.append(Path("/sys/fs/cgroup") / rel)
    except OSError:
        pass
    candidates.append(Path("/sys/fs/cgroup"))

    for d in candidates:
        cur = None
        peak = None
        try:
            cur = int((d / "memory.current").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pass
        try:
            peak = int((d / "memory.peak").read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pass
        if cur is not None or peak is not None:
            return {
                "available": True,
                "cgroup_path": str(d),
                "scope": "root_or_namespaced_cgroup_v2_mount"
                if d == Path("/sys/fs/cgroup")
                else "workload_scoped_cgroup_v2",
                "memory_current_bytes": cur,
                "memory_peak_bytes": peak,
                "shared_memory_limitations": (
                    "cgroup v2 memory.current/peak includes page cache and shared mappings "
                    "across all processes in the cgroup; distinct from per-process PSS."
                ),
            }
    return {
        "available": False,
        "cgroup_path": None,
        "scope": "unavailable",
        "memory_current_bytes": None,
        "memory_peak_bytes": None,
        "shared_memory_limitations": "cgroup v2 memory files unavailable; never substituted with zero.",
    }


class SampledPssCollector:
    """
    EXP-VII-07 / EXP-VII-14 compliant diagnostic `/proc/<pid>/smaps_rollup` collector:
    - Tracks expected population independently of successful observations.
    - Classifies observed, permission_denied, exited, malformed, unavailable.
    - Never substitutes zero for unavailable observations.
    - EXP-VII-14: A complete pass of the supervisor alone or a smaller cohort NEVER
      establishes full-population capacity validity. `capacity_measurement_valid`
      becomes True ONLY when at least one 100%-complete pass observed at least
      `required_full_cohort_processes`.
    """

    def __init__(
        self,
        interval_ms: float = 5.0,
        include_self_pid: bool = True,
        required_full_cohort_processes: int = 1,
    ):
        self.requested_interval_ms = interval_ms
        self._include_self_pid = include_self_pid
        self.required_full_cohort_processes = max(1, int(required_full_cohort_processes))
        self._lock = threading.Lock()
        self._pids: set[int] = set()
        self._expected_workers = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self.sample_count = 0
        self.complete_passes = 0
        self.full_cohort_complete_passes = 0
        self.diagnostic_complete_passes = 0
        self.incomplete_passes = 0
        self.expected_observations = 0
        self.successful_observations = 0
        self.permission_denied_observations = 0
        self.exited_observations = 0
        self.malformed_observations = 0
        self.unavailable_observations = 0
        self.peak_valid_aggregate_pss_kib: Optional[int] = None
        self.peak_valid_process_count: Optional[int] = None
        self.diagnostic_peak_pss_kib: Optional[int] = None
        self.total_collection_us = 0.0
        self.max_collection_us = 0.0
        self._intervals_ms: List[float] = []

    def add_worker_expected(self) -> None:
        with self._lock:
            self._expected_workers += 1

    def remove_worker_expected(self) -> None:
        with self._lock:
            self._expected_workers = max(0, self._expected_workers - 1)

    def add_pid(self, pid: int) -> None:
        with self._lock:
            self._pids.add(pid)

    def remove_pid(self, pid: int) -> None:
        with self._lock:
            self._pids.discard(pid)

    def record_observations(
        self, expected_processes: int, observations: List[Tuple[str, Optional[int]]], dur_us: float
    ) -> None:
        agg_pss = 0
        ok = 0
        perm = 0
        exited = 0
        malformed = 0
        other = 0
        for status, val in observations:
            if status == "observed" and val is not None:
                agg_pss += val
                ok += 1
            elif status == "permission_denied":
                perm += 1
            elif status == "exited":
                exited += 1
            elif status == "malformed":
                malformed += 1
            else:
                other += 1
        eff_expected = max(expected_processes, len(observations))
        missing_unseen = max(0, eff_expected - len(observations))
        total_unavail = perm + exited + malformed + other + missing_unseen
        is_complete = eff_expected > 0 and ok == eff_expected and total_unavail == 0
        is_full_cohort = is_complete and ok >= self.required_full_cohort_processes

        self.sample_count += 1
        self.expected_observations += eff_expected
        self.successful_observations += ok
        self.permission_denied_observations += perm
        self.exited_observations += exited
        self.malformed_observations += malformed
        self.unavailable_observations += total_unavail
        self.total_collection_us += dur_us
        if dur_us > self.max_collection_us:
            self.max_collection_us = dur_us
        if is_complete:
            self.complete_passes += 1
            if self.diagnostic_peak_pss_kib is None or agg_pss > self.diagnostic_peak_pss_kib:
                self.diagnostic_peak_pss_kib = agg_pss
            if is_full_cohort:
                self.full_cohort_complete_passes += 1
                if (
                    self.peak_valid_aggregate_pss_kib is None
                    or agg_pss > self.peak_valid_aggregate_pss_kib
                ):
                    self.peak_valid_aggregate_pss_kib = agg_pss
                    self.peak_valid_process_count = ok
            else:
                self.diagnostic_complete_passes += 1
        else:
            self.incomplete_passes += 1

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> Dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        return self.summarize()

    def summarize(self) -> Dict[str, Any]:
        mean_collection_us = (
            self.total_collection_us / self.sample_count if self.sample_count > 0 else 0.0
        )
        actual_mean_interval_ms = (
            sum(self._intervals_ms) / len(self._intervals_ms)
            if self._intervals_ms
            else self.requested_interval_ms
        )
        coverage = (
            self.successful_observations / float(self.expected_observations)
            if self.expected_observations > 0
            else 0.0
        )
        valid = (
            self.full_cohort_complete_passes > 0
            and self.peak_valid_aggregate_pss_kib is not None
        )
        reason = None
        if not valid:
            if self.complete_passes > 0:
                reason = (
                    f"no_full_cohort_complete_passes: required_processes="
                    f"{self.required_full_cohort_processes}, full_cohort_complete_passes=0, "
                    f"smaller_or_supervisor_only_passes={self.diagnostic_complete_passes}, "
                    f"incomplete_passes={self.incomplete_passes}"
                )
            else:
                reason = (
                    f"incomplete_coverage: 0/{self.sample_count} complete passes "
                    f"(required_processes={self.required_full_cohort_processes}, "
                    f"perm_denied={self.permission_denied_observations}, "
                    f"exited={self.exited_observations}, malformed={self.malformed_observations}, "
                    f"unavailable={self.unavailable_observations})"
                )
        return {
            "measurement_role": "diagnostic_sampling",
            "phase": "latency_workload_execution",
            "scope": PROCESS_SCOPE_SUPERVISOR_AND_ALL_WORKERS
            if self._include_self_pid
            else "firecracker_worker_processes",
            "accounting_methodology": ACCOUNTING_METHOD_DIAGNOSTIC_SAMPLED_PSS,
            "required_full_cohort_processes": self.required_full_cohort_processes,
            "requested_interval_ms": self.requested_interval_ms,
            "actual_mean_interval_ms": round(actual_mean_interval_ms, 3),
            "sample_count": self.sample_count,
            "complete_passes": self.complete_passes,
            "full_cohort_complete_passes": self.full_cohort_complete_passes,
            "diagnostic_complete_passes": self.diagnostic_complete_passes,
            "incomplete_passes": self.incomplete_passes,
            "mean_collection_duration_us": round(mean_collection_us, 3),
            "max_collection_duration_us": round(self.max_collection_us, 3),
            "total_measurement_overhead_us": round(self.total_collection_us, 3),
            "expected_process_observations": self.expected_observations,
            "successful_process_observations": self.successful_observations,
            "permission_denied_observations": self.permission_denied_observations,
            "exited_observations": self.exited_observations,
            "malformed_observations": self.malformed_observations,
            "unavailable_process_observations": self.unavailable_observations,
            "observation_coverage_ratio": round(coverage, 6),
            "capacity_measurement_valid": valid,
            "invalidity_reason": reason,
            "peak_valid_aggregate_pss_kib": self.peak_valid_aggregate_pss_kib,
            "peak_valid_process_count": self.peak_valid_process_count,
            "diagnostic_peak_pss_kib": self.diagnostic_peak_pss_kib,
        }

    def _run(self) -> None:
        last_t: Optional[float] = None
        self_pid = os.getpid()
        while not self._stop.is_set():
            now = time.perf_counter()
            if last_t is not None:
                self._intervals_ms.append((now - last_t) * 1000.0)
            last_t = now

            with self._lock:
                snapshot_pids = list(self._pids)
                expected_workers = self._expected_workers

            if self._include_self_pid:
                if self_pid not in snapshot_pids:
                    snapshot_pids.insert(0, self_pid)
                expected_total = 1 + expected_workers
            else:
                expected_total = expected_workers

            if expected_total > 0:
                t0 = time.perf_counter()
                obs = [observe_proc_pss_kib(pid) for pid in snapshot_pids]
                dur_us = (time.perf_counter() - t0) * 1_000_000.0
                self.record_observations(expected_total, obs, dur_us)

            self._stop.wait(self.requested_interval_ms / 1000.0)


def check_prereqs(args: argparse.Namespace) -> None:
    missing = []
    if not os.path.exists("/dev/kvm"):
        missing.append("/dev/kvm (hardware virtualization required)")

    if args.workload == "warm-clone":
        required_files = [
            ("expensive_warm_bench", args.expensive_warm_bench),
            ("expensive_cli", args.expensive_cli),
            ("kernel", args.kernel),
            ("initramfs", args.initramfs),
            ("disk", args.disk),
        ]
    else:
        required_files = [
            ("expensive_coding_agent_bin", args.expensive_coding_agent_bin),
            ("firecracker_coding_agent_script", args.firecracker_coding_agent_script),
            ("kernel", args.kernel),
            ("initramfs", args.initramfs),
            ("disk", args.disk),
        ]

    if args.fixture_manifest:
        required_files.append(("fixture_manifest", args.fixture_manifest))

    for label, path in required_files:
        if not path or not os.path.exists(path):
            missing.append(f"{label}={path}")

    fc_resolved = shutil.which(args.firecracker_bin) if args.firecracker_bin else None
    if not fc_resolved and args.firecracker_bin and os.path.isfile(args.firecracker_bin):
        fc_resolved = args.firecracker_bin
    if not fc_resolved:
        missing.append(f"firecracker_bin={args.firecracker_bin}")

    if missing:
        blocked = {
            "schema_version": SCHEMA_VERSION,
            "contract": f"frontier-vii-matched-{args.workload}-comparison",
            "workload": args.workload,
            "status": "BLOCKED",
            "missing_prerequisites": missing,
        }
        text = json.dumps(blocked, indent=2)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(text)
        sys.exit(2)

    args.firecracker_resolved = fc_resolved


def validate_expensive_warm_worker(
    worker: Any, expected_idx: Optional[int] = None
) -> Tuple[bool, List[str]]:
    """
    EXP-VII-21: Validates a real serialized `IsolatedWarmRunReport` (containing nested
    `worker_report: WarmWorkerExecReport`). Does NOT expect flattened fields or synthetic
    `divergent_disk_write_verified` flags.
    """
    errors: List[str] = []
    if not isinstance(worker, dict):
        return False, ["worker_not_an_object"]
    if worker.get("exit_code") != 0 or isinstance(worker.get("exit_code"), bool):
        errors.append(f"exit_code_nonzero:{worker.get('exit_code')}")
    if worker.get("timed_out") is not False:
        errors.append("worker_timed_out")
    if worker.get("reaped") is not True:
        errors.append("worker_not_reaped")
    if worker.get("disk_cleaned_up") is not True:
        errors.append("disk_not_cleaned_up")

    wr = worker.get("worker_report")
    if not isinstance(wr, dict):
        errors.append("missing_nested_worker_report")
        return False, errors

    conf = wr.get("confinement")
    if not isinstance(conf, dict):
        errors.append("missing_confinement_state")
    else:
        if conf.get("seccomp_mode") != 2:
            errors.append(f"seccomp_mode_not_strict:{conf.get('seccomp_mode')}")
        if conf.get("no_new_privs") is not True:
            errors.append("no_new_privs_not_true")

    fs_conf = wr.get("filesystem_confinement")
    if not isinstance(fs_conf, dict) or fs_conf.get("fs_open_blocked_by_seccomp") is not True:
        errors.append("fs_open_not_blocked_by_seccomp")

    outputs = wr.get("command_outputs")
    if not isinstance(outputs, list) or len(outputs) < 2:
        errors.append("missing_divergent_disk_command_outputs")
    else:
        read_out = outputs[1]
        if expected_idx is not None:
            expected_read = f"READ:ISO_WORKER_{expected_idx}"
            if read_out != expected_read:
                errors.append(f"divergent_disk_read_mismatch:expected={expected_read},actual={read_out}")
        elif not (isinstance(read_out, str) and read_out.startswith("READ:ISO_WORKER_")):
            errors.append(f"divergent_disk_read_invalid:{read_out}")

    return len(errors) == 0, errors


def _opt_finite(val: Any) -> Optional[float]:
    if _is_finite_number(val) and float(val) >= 0.0:
        return round(float(val), 3)
    return None


def _collect_stage_values(workers: List[Dict[str, Any]], key: str, nested: bool = True) -> List[float]:
    vals: List[float] = []
    for w in workers:
        src = w.get("worker_report") if nested else w
        if not isinstance(src, dict) or key not in src or src[key] is None:
            return []
        v = src[key]
        if not _is_finite_number(v) or float(v) < 0.0:
            return []
        vals.append(float(v))
    return vals


def extract_expensive_phases(report: Dict[str, Any]) -> Dict[str, Any]:
    """
    EXP-VII-17 / EXP-VII-21: Consumes the real `IsolatedWarmBenchSummary` and nested
    `IsolatedWarmRunReport.worker_report` structure.
    - Never substitutes 0.0 for unavailable measurements.
    - Keeps `kvm_restore_only_us` strictly distinct from complete worker creation and restore.
    """
    raw_workers = report.get("workers", [])
    valid_workers: List[Dict[str, Any]] = []
    if isinstance(raw_workers, list):
        for idx, w in enumerate(raw_workers):
            ok, _ = validate_expensive_warm_worker(w, expected_idx=idx)
            if ok:
                valid_workers.append(w)

    disk_copy_vals = _collect_stage_values(valid_workers, "disk_copy_us", nested=False)
    supervisor_wall_vals = _collect_stage_values(valid_workers, "supervisor_wall_us", nested=False)
    mem_verify_vals = _collect_stage_values(valid_workers, "memory_verify_us", nested=True)
    disk_hash_vals = _collect_stage_values(valid_workers, "disk_hash_us", nested=True)
    kvm_restore_vals = _collect_stage_values(valid_workers, "restore_us", nested=True)
    guest_ready_phase_vals = _collect_stage_values(valid_workers, "guest_ready_phase_us", nested=True)
    guest_ready_cum_vals = _collect_stage_values(valid_workers, "guest_ready_us", nested=True)
    workload_exec_vals = _collect_stage_values(valid_workers, "workload_exec_us", nested=True)
    destroy_vals = _collect_stage_values(valid_workers, "destroy_us", nested=True)

    # Complete worker creation + verification + restore (distinct from KVM restore alone)
    worker_create_and_restore_vals: List[float] = []
    if (
        len(valid_workers) > 0
        and len(mem_verify_vals) == len(valid_workers)
        and len(disk_hash_vals) == len(valid_workers)
        and len(kvm_restore_vals) == len(valid_workers)
    ):
        worker_create_and_restore_vals = [
            mv + dh + rs for mv, dh, rs in zip(mem_verify_vals, disk_hash_vals, kvm_restore_vals)
        ]

    agg_disk = _opt_finite(report.get("aggregate_disk_copy_us"))
    return {
        "valid_worker_count": len(valid_workers),
        "phase_1_base_boot_to_guest_ready_us": _opt_finite(report.get("cold_base_boot_to_ready_us")),
        "phase_2_snapshot_creation_us": _opt_finite(report.get("cold_snapshot_create_us")),
        "phase_3_template_preparation_us": _opt_finite(report.get("cold_template_ingest_us")),
        "phase_4_disk_preparation_us": {
            "aggregate_us": agg_disk,
            "per_worker": compute_stats(disk_copy_vals),
        },
        "phase_5_worker_creation_and_restore_us": {
            "kvm_restore_only_us": compute_stats(kvm_restore_vals),
            "memory_verify_us": compute_stats(mem_verify_vals),
            "disk_hash_us": compute_stats(disk_hash_vals),
            "complete_worker_verify_and_restore_us": compute_stats(worker_create_and_restore_vals),
            "supervisor_total_worker_wall_us": compute_stats(supervisor_wall_vals),
        },
        "phase_6_guest_readiness_and_workload_us": {
            "guest_ready_phase_us": compute_stats(guest_ready_phase_vals),
            "guest_ready_cumulative_us": compute_stats(guest_ready_cum_vals),
            "workload_exec_us": compute_stats(workload_exec_vals),
        },
        "phase_7_complete_cleanup_us": compute_stats(destroy_vals),
    }


def run_expensive_warm(
    args: argparse.Namespace, clones: int, mode: str, controlled_memory_phase: bool = False
) -> Dict[str, Any]:
    """
    Runs isolated_warm_clone_bench.
    EXP-VII-17: Latency & whole-experiment runs execute with EXPENSIVE_RESIDENT_MEMORY_PHASE=0
    so barrier coordination never contaminates latency or whole-experiment CPU.
    """
    env = os.environ.copy()
    env["EXPENSIVE_TEST_KERNEL"] = args.kernel
    env["EXPENSIVE_TEST_INITRAMFS"] = args.initramfs
    env["EXPENSIVE_TEST_DISK"] = args.disk
    env["EXPENSIVE_CLI_BIN"] = args.expensive_cli
    env["EXPENSIVE_ISOLATED_CLONES"] = str(clones)
    env["EXPENSIVE_ISOLATED_CONCURRENT"] = "1" if mode == "concurrent" else "0"
    env["EXPENSIVE_ISOLATION_PROFILE"] = args.isolation_profile
    env["EXPENSIVE_RESIDENT_MEMORY_PHASE"] = "1" if controlled_memory_phase else "0"

    t0 = time.perf_counter()
    proc = subprocess.run(
        [args.expensive_warm_bench],
        env=env,
        capture_output=True,
        text=True,
        timeout=args.timeout_secs,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        return {
            "status": "FAIL",
            "returncode": proc.returncode,
            "elapsed_ms": round(elapsed_ms, 3),
            "stderr_tail": proc.stderr[-1500:],
        }

    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {
            "status": "FAIL",
            "returncode": proc.returncode,
            "elapsed_ms": round(elapsed_ms, 3),
            "error": f"invalid JSON from isolated_warm_clone_bench: {exc}",
            "stdout_tail": proc.stdout[-1000:],
        }

    raw_workers = report.get("workers", [])
    worker_errors: List[str] = []
    validated_workers = 0
    if isinstance(raw_workers, list) and len(raw_workers) == clones:
        for idx, w in enumerate(raw_workers):
            w_ok, w_errs = validate_expensive_warm_worker(w, expected_idx=idx)
            if w_ok:
                validated_workers += 1
            else:
                worker_errors.extend([f"worker_{idx}:{e}" for e in w_errs])
    else:
        worker_errors.append(
            f"worker_count_mismatch:expected={clones},actual={len(raw_workers) if isinstance(raw_workers, list) else 'not_a_list'}"
        )
    passed = int(report.get("passed_workers", 0))
    failed = int(report.get("failed_workers", 0))
    ok = (
        passed == clones
        and validated_workers == clones
        and failed == 0
        and bool(report.get("all_seccomp_enforced", False))
        and bool(report.get("all_fs_confinement_enforced", False))
        and bool(report.get("all_divergent_disk_writes_verified", False))
        and bool(report.get("all_disks_cleaned_up", False))
        and bool(report.get("all_pidfd_reaped", False))
    )
    return {
        "status": "PASS" if ok else "FAIL",
        "elapsed_ms": round(elapsed_ms, 3),
        "phases": extract_expensive_phases(report),
        "report": report,
    }


def boot_and_snapshot_firecracker(
    fc_bin: str,
    kernel: Path,
    initramfs: Path,
    base_disk: Path,
    work_dir: Path,
    timeout_s: float,
) -> Tuple[Path, Path, Path, float, float]:
    checkpoint_disk = work_dir / "fc-checkpoint-base.ext4"
    copy_disk_cow_or_full(base_disk, checkpoint_disk)

    sock_path = str(work_dir / "fc-base.sock")
    snap_state = work_dir / "fc-vmstate.bin"
    snap_mem = work_dir / "fc-mem.bin"

    t_boot = time.perf_counter()
    proc = subprocess.Popen(
        [fc_bin, "--api-sock", sock_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_socket(sock_path, timeout_s=5.0)
        for method, path, body in [
            ("PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": 128, "smt": False}),
            (
                "PUT",
                "/boot-source",
                {
                    "kernel_image_path": str(kernel),
                    "initrd_path": str(initramfs),
                    "boot_args": FC_CMDLINE,
                },
            ),
            (
                "PUT",
                "/drives/rootfs",
                {
                    "drive_id": "rootfs",
                    "path_on_host": str(checkpoint_disk),
                    "is_root_device": False,
                    "is_read_only": False,
                },
            ),
            ("PUT", "/actions", {"action_type": "InstanceStart"}),
        ]:
            status, resp = fc_api(sock_path, method, path, body)
            if status not in (200, 204):
                raise RuntimeError(f"Firecracker base {method} {path} failed ({status}): {resp}")

        assert proc.stdout is not None
        read_until_marker(
            proc.stdout.fileno(), b"EXPENSIVE_AGENT_FC_READY", timeout_s=min(timeout_s, 30.0)
        )
        cold_boot_us = (time.perf_counter() - t_boot) * 1_000_000.0

        t_snap = time.perf_counter()
        status, resp = fc_api(sock_path, "PATCH", "/vm", {"state": "Paused"})
        if status not in (200, 204):
            raise RuntimeError(f"Firecracker pause failed ({status}): {resp}")

        status, resp = fc_api(
            sock_path,
            "PUT",
            "/snapshot/create",
            {
                "snapshot_type": "Full",
                "snapshot_path": str(snap_state),
                "mem_file_path": str(snap_mem),
            },
        )
        if status not in (200, 204):
            raise RuntimeError(f"Firecracker snapshot create failed ({status}): {resp}")
        snap_create_us = (time.perf_counter() - t_snap) * 1_000_000.0
        return snap_state, snap_mem, checkpoint_disk, cold_boot_us, snap_create_us
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)


def run_firecracker_clone(
    idx: int,
    fc_bin: str,
    snap_state: Path,
    snap_mem: Path,
    checkpoint_disk: Path,
    work_dir: Path,
    collector: Optional[SampledPssCollector],
    timeout_s: float,
    resident_ready_event: Optional[threading.Event] = None,
    resident_release_event: Optional[threading.Event] = None,
    resident_pids_out: Optional[Dict[int, int]] = None,
    resident_lock: Optional[threading.Lock] = None,
) -> Dict[str, Any]:
    t_total = time.perf_counter()
    clone_disk = work_dir / f"fc-clone-{idx}.ext4"
    sock_path = str(work_dir / f"fc-clone-{idx}.sock")
    marker = f"ISO_WORKER_{idx}"
    tag_ping = f"p{idx}"
    tag_write = f"w{idx}"
    tag_read = f"r{idx}"

    t_copy = time.perf_counter()
    copy_disk_cow_or_full(checkpoint_disk, clone_disk)
    disk_copy_us = (time.perf_counter() - t_copy) * 1_000_000.0

    if collector is not None:
        collector.add_worker_expected()
    t_spawn = time.perf_counter()
    proc = subprocess.Popen(
        [fc_bin, "--api-sock", sock_path],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if collector is not None:
        collector.add_pid(proc.pid)
    worker_cpu_ms = 0.0
    divergent_verified = False
    fixture_incompatible = False
    error_msg: Optional[str] = None
    restore_us = 0.0
    guest_ready_phase_us = 0.0
    guest_ready_cumulative_us = 0.0
    workload_exec_us = 0.0
    cleanup_us = 0.0

    try:
        wait_for_socket(sock_path, timeout_s=5.0)
        status, resp = fc_api(
            sock_path,
            "PUT",
            "/snapshot/load",
            {
                "snapshot_path": str(snap_state),
                "mem_backend": {"backend_type": "File", "backend_path": str(snap_mem)},
                "resume_vm": False,
            },
        )
        if status not in (200, 204):
            raise RuntimeError(f"snapshot/load failed ({status}): {resp}")

        status, resp = fc_api(
            sock_path,
            "PATCH",
            "/drives/rootfs",
            {"drive_id": "rootfs", "path_on_host": str(clone_disk)},
        )
        if status not in (200, 204):
            raise RuntimeError(f"PATCH /drives/rootfs failed ({status}): {resp}")

        status, resp = fc_api(sock_path, "PATCH", "/vm", {"state": "Resumed"})
        if status not in (200, 204):
            raise RuntimeError(f"PATCH /vm Resumed failed ({status}): {resp}")
        restore_us = (time.perf_counter() - t_spawn) * 1_000_000.0

        assert proc.stdin is not None and proc.stdout is not None
        # EXP-VII-17: Measure guest-observable readiness independently of host restore
        t_ready_phase = time.perf_counter()
        send_paced_serial(proc.stdin, f"PING:{tag_ping}")
        try:
            read_until_marker(
                proc.stdout.fileno(),
                f"PONG:{tag_ping}".encode("utf-8"),
                timeout_s=min(timeout_s, 10.0),
            )
        except TimeoutError as exc:
            fixture_incompatible = True
            raise RuntimeError(
                f"guest initramfs does not support native agent_fc PING/WRITE_DISK/READ_DISK protocol: {exc}"
            ) from exc
        now_ready = time.perf_counter()
        guest_ready_phase_us = (now_ready - t_ready_phase) * 1_000_000.0
        guest_ready_cumulative_us = (now_ready - t_total) * 1_000_000.0

        # Equivalent divergent-write and readback workload (/mnt/clone_marker.txt)
        t_work = time.perf_counter()
        send_paced_serial(proc.stdin, f"WRITE_DISK:{tag_write}:{marker}")
        w_out = read_until_marker(
            proc.stdout.fileno(),
            f"DONE:{tag_write}:".encode("utf-8"),
            timeout_s=min(timeout_s, 15.0),
        )
        send_paced_serial(proc.stdin, f"READ_DISK:{tag_read}")
        r_out = read_until_marker(
            proc.stdout.fileno(),
            f"DONE:{tag_read}:".encode("utf-8"),
            timeout_s=min(timeout_s, 15.0),
        )
        workload_exec_us = (time.perf_counter() - t_work) * 1_000_000.0

        # Optional controlled resident-memory hold (EXP-VII-14)
        if (
            resident_ready_event is not None
            and resident_release_event is not None
            and resident_pids_out is not None
            and resident_lock is not None
        ):
            with resident_lock:
                resident_pids_out[idx] = proc.pid
            resident_ready_event.set()
            resident_release_event.wait(timeout=min(timeout_s, 30.0))

        cpu_sample = read_proc_cpu_ms(proc.pid)
        if cpu_sample is not None:
            worker_cpu_ms = cpu_sample

        echoed = (
            f"WROTE:{tag_write}:".encode("utf-8") in w_out
            and f"READ:{tag_read}:{marker}".encode("utf-8") in r_out
        )

        t_clean = time.perf_counter()
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)
        cleanup_us = (time.perf_counter() - t_clean) * 1_000_000.0

        persisted = marker.encode("utf-8") in clone_disk.read_bytes()
        divergent_verified = bool(echoed and persisted)
        if not divergent_verified:
            error_msg = (
                f"divergent disk verification failed (echoed={echoed}, persisted={persisted})"
            )
    except Exception as exc:
        error_msg = str(exc)
    finally:
        if collector is not None:
            collector.remove_pid(proc.pid)
            collector.remove_worker_expected()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3.0)
        for p in (clone_disk, Path(sock_path)):
            try:
                p.unlink()
            except FileNotFoundError:
                pass

    wall_us = (time.perf_counter() - t_total) * 1_000_000.0
    status_str = (
        "INCOMPLETE"
        if fixture_incompatible
        else ("PASS" if (error_msg is None and divergent_verified) else "FAIL")
    )
    return {
        "worker_index": idx,
        "status": status_str,
        "fixture_incompatible": fixture_incompatible,
        "disk_copy_us": round(disk_copy_us, 3),
        "restore_us": round(restore_us, 3),
        "guest_ready_phase_us": round(guest_ready_phase_us, 3),
        "guest_ready_cumulative_us": round(guest_ready_cumulative_us, 3),
        "workload_exec_us": round(workload_exec_us, 3),
        "cleanup_us": round(cleanup_us, 3),
        "wall_us": round(wall_us, 3),
        "worker_cpu_ms": round(worker_cpu_ms, 3),
        "divergent_disk_write_verified": divergent_verified,
        "disk_cleaned_up": not clone_disk.exists(),
        "error": error_msg,
    }


def run_firecracker_controlled_resident_memory(
    args: argparse.Namespace, clones: int
) -> Dict[str, Any]:
    """
    EXP-VII-14: Dedicated Firecracker controlled resident-memory phase matching
    Expensive's controlled resident-memory phase: all N workers are restored,
    execute the workload, and remain simultaneously resident until 100% of
    (supervisor + N workers) are observed via /proc/<pid>/smaps_rollup.
    """
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="expensive-fc-crm-") as tmp:
        work_dir = Path(tmp)
        try:
            snap_state, snap_mem, checkpoint_disk, _, _ = boot_and_snapshot_firecracker(
                args.firecracker_resolved,
                Path(args.kernel),
                Path(args.initramfs),
                Path(args.disk),
                work_dir,
                float(args.timeout_secs),
            )
        except Exception as exc:
            return {
                "phase": CONTROLLED_RESIDENT_PHASE,
                "scope": PROCESS_SCOPE_SUPERVISOR_AND_ALL_WORKERS,
                "methodology": FIRECRACKER_CONTROLLED_METHODOLOGY,
                "expected_worker_count": clones,
                "workers_reached_barrier": 0,
                "workers_captured_while_resident": 0,
                "workers_succeeded": 0,
                "observed_worker_count": 0,
                "unavailable_worker_count": clones,
                "supervisor_observed": False,
                "cohort_coverage_ratio": 0.0,
                "coverage_ratio": 0.0,
                "barrier_timed_out": False,
                "coordination_succeeded": False,
                "all_workloads_succeeded": False,
                "capacity_measurement_valid": False,
                "invalidity_reason": f"firecracker_base_snapshot_failed: {exc}",
                "simultaneous_aggregate_pss_kib": None,
                "workers_aggregate_pss_kib": None,
                "supervisor_pss_kib": None,
            }

        ready_events = [threading.Event() for _ in range(clones)]
        release_event = threading.Event()
        resident_pids: Dict[int, int] = {}
        lock = threading.Lock()
        workers: List[Dict[str, Any]] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=clones) as ex:
            futs = [
                ex.submit(
                    run_firecracker_clone,
                    idx,
                    args.firecracker_resolved,
                    snap_state,
                    snap_mem,
                    checkpoint_disk,
                    work_dir,
                    None,
                    float(args.timeout_secs),
                    ready_events[idx],
                    release_event,
                    resident_pids,
                    lock,
                )
                for idx in range(clones)
            ]

            deadline = time.monotonic() + min(float(args.timeout_secs), 30.0)
            reached = 0
            for ev in ready_events:
                rem = max(0.0, deadline - time.monotonic())
                if ev.wait(timeout=rem):
                    reached += 1

            sup_status, sup_pss = observe_proc_pss_kib(os.getpid())
            worker_pss_sum = 0
            captured = 0
            if reached == clones:
                with lock:
                    pids_snapshot = dict(resident_pids)
                for idx in range(clones):
                    pid = pids_snapshot.get(idx)
                    if pid is not None:
                        st, pss = observe_proc_pss_kib(pid)
                        if st == "observed" and pss is not None:
                            worker_pss_sum += pss
                            captured += 1

            release_event.set()
            for fut in futs:
                workers.append(fut.result())

        succeeded = sum(1 for w in workers if w["status"] == "PASS")
        all_ok = succeeded == clones
        sup_ok = sup_status == "observed" and sup_pss is not None
        barrier_timed_out = reached < clones
        coord_ok = (not barrier_timed_out) and (captured == clones)
        valid = (
            clones > 0
            and reached == clones
            and captured == clones
            and all_ok
            and sup_ok
            and coord_ok
        )
        total_expected = clones + 1
        total_observed = captured + (1 if sup_ok else 0)
        reason = None
        if not valid:
            reason = (
                f"incomplete_firecracker_controlled_resident_memory: "
                f"reached={reached}/{clones}, captured={captured}/{clones}, "
                f"succeeded={succeeded}/{clones}, sup_status={sup_status}"
            )
        return {
            "phase": CONTROLLED_RESIDENT_PHASE,
            "scope": PROCESS_SCOPE_SUPERVISOR_AND_ALL_WORKERS,
            "methodology": FIRECRACKER_CONTROLLED_METHODOLOGY,
            "expected_worker_count": clones,
            "workers_reached_barrier": reached,
            "workers_captured_while_resident": captured,
            "workers_succeeded": succeeded,
            "observed_worker_count": captured,
            "unavailable_worker_count": max(0, clones - captured),
            "supervisor_observed": sup_ok,
            "cohort_coverage_ratio": (captured / float(clones)) if clones > 0 else 0.0,
            "coverage_ratio": (total_observed / float(total_expected)) if total_expected > 0 else 0.0,
            "barrier_timed_out": barrier_timed_out,
            "coordination_succeeded": coord_ok,
            "all_workloads_succeeded": all_ok,
            "capacity_measurement_valid": valid,
            "invalidity_reason": reason,
            "supervisor_pss_kib": sup_pss if sup_ok else None,
            "workers_aggregate_pss_kib": worker_pss_sum if valid else None,
            "simultaneous_aggregate_pss_kib": (int(sup_pss) + worker_pss_sum)
            if valid and sup_pss is not None
            else None,
            "phase_wall_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }


def run_firecracker_warm(args: argparse.Namespace, clones: int, mode: str) -> Dict[str, Any]:
    t0 = time.perf_counter()
    sup_cpu_before = capture_rusage_cpu_ms(resource.RUSAGE_SELF)
    child_cpu_before = capture_rusage_cpu_ms(resource.RUSAGE_CHILDREN)

    with tempfile.TemporaryDirectory(prefix="expensive-fc-warm-") as tmp:
        work_dir = Path(tmp)
        try:
            snap_state, snap_mem, checkpoint_disk, cold_boot_us, snap_create_us = (
                boot_and_snapshot_firecracker(
                    args.firecracker_resolved,
                    Path(args.kernel),
                    Path(args.initramfs),
                    Path(args.disk),
                    work_dir,
                    float(args.timeout_secs),
                )
            )
        except Exception as exc:
            return {
                "status": "FAIL",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                "error": f"Firecracker base snapshot creation failed: {exc}",
            }

        required_full = (1 + clones) if mode == "concurrent" else 2
        collector = SampledPssCollector(
            interval_ms=5.0,
            include_self_pid=True,
            required_full_cohort_processes=required_full,
        )
        collector.start()
        t_batch = time.perf_counter()
        workers: List[Dict[str, Any]] = []
        if mode == "concurrent":
            with concurrent.futures.ThreadPoolExecutor(max_workers=clones) as ex:
                futs = [
                    ex.submit(
                        run_firecracker_clone,
                        idx,
                        args.firecracker_resolved,
                        snap_state,
                        snap_mem,
                        checkpoint_disk,
                        work_dir,
                        collector,
                        float(args.timeout_secs),
                    )
                    for idx in range(clones)
                ]
                for fut in futs:
                    workers.append(fut.result())
        else:
            for idx in range(clones):
                workers.append(
                    run_firecracker_clone(
                        idx,
                        args.firecracker_resolved,
                        snap_state,
                        snap_mem,
                        checkpoint_disk,
                        work_dir,
                        collector,
                        float(args.timeout_secs),
                    )
                )

        batch_wall_us = (time.perf_counter() - t_batch) * 1_000_000.0
        pss_telemetry = collector.stop()
        sup_cpu_ms = capture_rusage_cpu_ms(resource.RUSAGE_SELF) - sup_cpu_before
        child_cpu_ms = capture_rusage_cpu_ms(resource.RUSAGE_CHILDREN) - child_cpu_before
        cg_mem = capture_workload_cgroup_memory()

        passed_workers = [w for w in workers if w["status"] == "PASS"]
        passed = len(passed_workers)
        incompatible = any(w.get("fixture_incompatible") for w in workers)
        failed = len(workers) - passed
        total_cpu_ms = sum(float(w["worker_cpu_ms"]) for w in passed_workers)
        denom = float(passed) if passed > 0 else 0.0

        status_str = (
            "INCOMPLETE"
            if incompatible
            else ("PASS" if (passed == clones and failed == 0) else "FAIL")
        )
        phases = {
            "phase_1_base_boot_to_guest_ready_us": round(cold_boot_us, 3),
            "phase_2_snapshot_creation_us": round(snap_create_us, 3),
            "phase_3_template_preparation_us": 0.0,
            "phase_3_note": "not_applicable_direct_file_backend",
            "phase_4_disk_preparation_us": {
                "aggregate_us": round(sum(float(w["disk_copy_us"]) for w in passed_workers), 3),
                "per_worker": compute_stats([float(w["disk_copy_us"]) for w in passed_workers]),
            },
            "phase_5_worker_creation_and_restore_us": {
                "complete_worker_create_and_restore_us": compute_stats(
                    [float(w["restore_us"]) for w in passed_workers]
                ),
            },
            "phase_6_guest_readiness_and_workload_us": {
                "guest_ready_phase_us": compute_stats(
                    [float(w["guest_ready_phase_us"]) for w in passed_workers]
                ),
                "guest_ready_cumulative_us": compute_stats(
                    [float(w["guest_ready_cumulative_us"]) for w in passed_workers]
                ),
                "workload_exec_us": compute_stats(
                    [float(w["workload_exec_us"]) for w in passed_workers]
                ),
            },
            "phase_7_complete_cleanup_us": compute_stats(
                [float(w["cleanup_us"]) for w in passed_workers]
            ),
        }
        return {
            "status": status_str,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "phases": phases,
            "report": {
                "mode": "firecracker_snapshot_restore",
                "concurrent": mode == "concurrent",
                "clone_count": clones,
                "cold_base_boot_us": round(cold_boot_us, 3),
                "cold_snapshot_create_us": round(snap_create_us, 3),
                "aggregate_wall_us": round(batch_wall_us, 3),
                "aggregate_supervisor_cpu_ms": round(sup_cpu_ms, 3),
                "aggregate_worker_cpu_ms": round(total_cpu_ms, 3),
                "whole_process_tree_cpu_ms": round(sup_cpu_ms + child_cpu_ms, 3),
                "worker_cpu_ms_per_workload": round(total_cpu_ms / denom, 3) if denom > 0 else None,
                "amortized_total_cpu_ms_per_workload": round((sup_cpu_ms + child_cpu_ms) / denom, 3)
                if denom > 0
                else None,
                "sampled_aggregate_pss_telemetry": pss_telemetry,
                "workload_cgroup_memory": cg_mem,
                "passed_workers": passed,
                "failed_workers": failed,
                "all_divergent_disk_writes_verified": all(
                    w["divergent_disk_write_verified"] for w in workers
                ),
                "all_disks_cleaned_up": all(w["disk_cleaned_up"] for w in workers),
                "workers": workers,
            },
        }


def _validate_controlled_resident_memory_report(
    crm: Dict[str, Any], engine_name: str
) -> Tuple[bool, Optional[int], List[str]]:
    """
    EXP-VII-19: Strict validation against the canonical Rust `ControlledResidentMemoryReport`
    schema. Never defaults missing fields to matching labels or assumes validity.
    """
    errors: List[str] = []
    for req_str in ("phase", "scope", "methodology"):
        v = crm.get(req_str)
        if not isinstance(v, str) or not v.strip():
            errors.append(f"missing_or_empty_{req_str}")

    for req_int in (
        "expected_worker_count",
        "workers_reached_barrier",
        "workers_captured_while_resident",
        "workers_succeeded",
        "observed_worker_count",
        "unavailable_worker_count",
    ):
        if not _is_non_negative_int(crm.get(req_int)):
            errors.append(f"missing_or_invalid_{req_int}")

    for req_bool in (
        "supervisor_observed",
        "barrier_timed_out",
        "coordination_succeeded",
        "all_workloads_succeeded",
        "capacity_measurement_valid",
    ):
        if not isinstance(crm.get(req_bool), bool):
            errors.append(f"missing_or_invalid_{req_bool}")

    for req_ratio in ("cohort_coverage_ratio", "coverage_ratio"):
        v = crm.get(req_ratio)
        if not _is_finite_number(v) or not (0.0 <= float(v) <= 1.0):
            errors.append(f"missing_or_invalid_{req_ratio}")

    if errors:
        return False, None, errors

    expected = crm["expected_worker_count"]
    if expected <= 0:
        errors.append("expected_worker_count_must_be_positive")
    if crm["barrier_timed_out"]:
        errors.append("barrier_timed_out")
    if not crm["coordination_succeeded"]:
        errors.append("barrier_coordination_failed")
    if not crm["all_workloads_succeeded"] or crm["workers_succeeded"] != expected:
        errors.append(f"incomplete_workloads_succeeded:{crm['workers_succeeded']}/{expected}")
    if crm["workers_reached_barrier"] != expected:
        errors.append(f"incomplete_barrier_reach:{crm['workers_reached_barrier']}/{expected}")
    if crm["workers_captured_while_resident"] != expected:
        errors.append(
            f"incomplete_resident_capture:{crm['workers_captured_while_resident']}/{expected}"
        )
    if crm["observed_worker_count"] != expected or crm["unavailable_worker_count"] != 0:
        errors.append(
            f"incomplete_observed_workers:{crm['observed_worker_count']}/{expected} "
            f"(unavailable={crm['unavailable_worker_count']})"
        )
    if not crm["supervisor_observed"]:
        errors.append("supervisor_not_observed")
    if float(crm["cohort_coverage_ratio"]) != 1.0:
        errors.append(f"cohort_coverage_ratio_incomplete:{crm['cohort_coverage_ratio']}")
    if float(crm["coverage_ratio"]) != 1.0:
        errors.append(f"coverage_ratio_incomplete:{crm['coverage_ratio']}")
    if not crm["capacity_measurement_valid"]:
        errors.append(crm.get("invalidity_reason") or f"{engine_name}_capacity_measurement_invalid")

    sup_pss = crm.get("supervisor_pss_kib")
    workers_pss = crm.get("workers_aggregate_pss_kib")
    sim_pss = crm.get("simultaneous_aggregate_pss_kib")
    if not (_is_finite_number(sup_pss) and _is_finite_number(workers_pss) and _is_finite_number(sim_pss)):
        errors.append("missing_or_non_finite_pss_components")
    elif float(sup_pss) < 0 or float(workers_pss) < 0 or float(sim_pss) <= 0:
        errors.append("invalid_non_positive_simultaneous_pss")
    elif int(sup_pss) + int(workers_pss) != int(sim_pss):
        errors.append(
            f"simultaneous_pss_sum_mismatch:{sup_pss}+{workers_pss}!={sim_pss}"
        )

    if errors:
        return False, None, errors
    return True, int(sim_pss), []


def extract_capacity_memory_descriptor(
    engine_result: Dict[str, Any], engine_name: str
) -> Dict[str, Any]:
    """
    EXP-VII-14 / EXP-VII-19: Extract a strictly validated capacity memory descriptor.
    Preserves the producer's REAL `phase`, `scope`, `methodology`, and `expected_worker_count`.
    NEVER substitutes default labels to manufacture equivalence.
    """
    crm = engine_result.get("controlled_resident_memory")
    if crm is None and isinstance(engine_result.get("report"), dict):
        crm = engine_result["report"].get("controlled_resident_memory")

    if isinstance(crm, dict):
        valid, sim_pss, errs = _validate_controlled_resident_memory_report(crm, engine_name)
        return {
            "source": "controlled_resident_memory",
            "valid": valid,
            "pss_kib": sim_pss,
            "cohort_size": crm.get("expected_worker_count"),
            "phase": crm.get("phase"),
            "scope": crm.get("scope"),
            "methodology": crm.get("methodology"),
            "omission_reason": None if valid else "; ".join(errs),
        }

    report = engine_result.get("report", {}) if isinstance(engine_result.get("report"), dict) else {}
    tel = report.get("sampled_aggregate_pss_telemetry")
    if isinstance(tel, dict):
        valid = bool(tel.get("capacity_measurement_valid")) and _is_finite_number(
            tel.get("peak_valid_aggregate_pss_kib")
        )
        req_procs = tel.get("required_full_cohort_processes")
        cohort = (req_procs - 1) if _is_non_negative_int(req_procs) and req_procs >= 2 else None
        return {
            "source": "sampled_aggregate_pss_telemetry",
            "valid": valid,
            "pss_kib": int(tel["peak_valid_aggregate_pss_kib"]) if valid else None,
            "cohort_size": cohort,
            "phase": tel.get("phase"),
            "scope": tel.get("scope"),
            "methodology": tel.get("accounting_methodology"),
            "omission_reason": None
            if valid
            else (tel.get("invalidity_reason") or f"{engine_name}_sampled_pss_coverage_incomplete"),
        }

    return {
        "source": "unavailable",
        "valid": False,
        "pss_kib": None,
        "cohort_size": None,
        "phase": None,
        "scope": None,
        "methodology": None,
        "omission_reason": f"{engine_name}_no_capacity_memory_measurement",
    }


def build_comparison(exp: Dict[str, Any], fc: Dict[str, Any]) -> Dict[str, Any]:
    """
    EXP-VII-14 / EXP-VII-17 / EXP-VII-19: Build matched comparison metrics.
    Reports functional validity, memory qualification, and comparative qualification separately.
    Omits competitive memory ratio unless BOTH engines pass every validity gate AND match
    exactly on (cohort_size, phase, scope, methodology).
    """
    comp: Dict[str, Any] = {
        "memory_qualification_status": "NOT_RUN",
        "comparative_qualification_status": "INCOMPLETE",
        "isolation_model_differences": {
            "expensive": (
                "Independent confined worker processes (PR_SET_DUMPABLE=0, Landlock LSM, "
                "stacked no-fs-open seccomp-bpf, pidfd supervision, capability-only FDs) "
                "restoring 4x-sealed memfd with unconditional bounded 1 MiB streaming full "
                "SHA-256 memory verification and checkpoint disk SHA-256 verification per restore."
            ),
            "firecracker": (
                "Independent firecracker VMM processes restoring File mem_backend snapshot "
                "without per-restore full-memory SHA-256 verification, without disk checkpoint "
                "SHA-256 verification, and without external jailer unless launched via jailer."
            ),
        },
    }
    if exp.get("status") == "PASS" and fc.get("status") == "PASS":
        er = exp["report"]
        fr = fc["report"]
        exp_wall = _opt_finite(er.get("aggregate_wall_us"))
        fc_wall = _opt_finite(fr.get("aggregate_wall_us"))

        exp_mem = extract_capacity_memory_descriptor(exp, "expensive")
        fc_mem = extract_capacity_memory_descriptor(fc, "firecracker")

        both_mem_valid = bool(exp_mem["valid"] and fc_mem["valid"])
        comp["memory_qualification_status"] = "VALID" if both_mem_valid else "INVALID"

        pss_ratio = None
        omission_reasons: List[str] = []
        if not exp_mem["valid"]:
            omission_reasons.append(f"expensive:{exp_mem['omission_reason']}")
        if not fc_mem["valid"]:
            omission_reasons.append(f"firecracker:{fc_mem['omission_reason']}")

        if not omission_reasons:
            if exp_mem["cohort_size"] != fc_mem["cohort_size"]:
                omission_reasons.append(
                    f"cohort_size_mismatch ({exp_mem['cohort_size']} vs {fc_mem['cohort_size']})"
                )
            if exp_mem["phase"] != fc_mem["phase"]:
                omission_reasons.append(
                    f"phase_mismatch ({exp_mem['phase']} vs {fc_mem['phase']})"
                )
            if exp_mem["scope"] != fc_mem["scope"]:
                omission_reasons.append(
                    f"scope_mismatch ({exp_mem['scope']} vs {fc_mem['scope']})"
                )
            if exp_mem["methodology"] != fc_mem["methodology"]:
                omission_reasons.append(
                    f"methodology_mismatch ({exp_mem['methodology']} vs {fc_mem['methodology']})"
                )

        if not omission_reasons and fc_mem["pss_kib"] and fc_mem["pss_kib"] > 0:
            pss_ratio = round(exp_mem["pss_kib"] / float(fc_mem["pss_kib"]), 4)
            omission_reason = None
            comp["comparative_qualification_status"] = "QUALIFIED"
        else:
            omission_reason = "; ".join(omission_reasons) or "insufficient_valid_memory_coverage"
            if both_mem_valid and any("methodology_mismatch" in r for r in omission_reasons):
                comp["comparative_qualification_status"] = "OMITTED_METHODOLOGY_MISMATCH"
            else:
                comp["comparative_qualification_status"] = "INCOMPLETE"

        comp["metrics"] = {
            "expensive_aggregate_wall_us": exp_wall,
            "firecracker_aggregate_wall_us": fc_wall,
            "wall_ratio_expensive_over_firecracker": round(exp_wall / fc_wall, 4)
            if exp_wall is not None and fc_wall is not None and fc_wall > 0
            else None,
            "expensive_capacity_memory": exp_mem,
            "firecracker_capacity_memory": fc_mem,
            "expensive_valid_simultaneous_pss_kib": exp_mem["pss_kib"],
            "firecracker_valid_simultaneous_pss_kib": fc_mem["pss_kib"],
            "pss_ratio_expensive_over_firecracker": pss_ratio,
            "memory_ratio_omitted_reason": omission_reason,
            "expensive_worker_cpu_ms_per_workload": er.get("worker_cpu_ms_per_workload"),
            "firecracker_worker_cpu_ms_per_workload": fr.get("worker_cpu_ms_per_workload"),
            "expensive_amortized_total_cpu_ms_per_workload": er.get(
                "amortized_total_cpu_ms_per_workload"
            ),
            "firecracker_amortized_total_cpu_ms_per_workload": fr.get(
                "amortized_total_cpu_ms_per_workload"
            ),
            "firecracker_whole_process_tree_cpu_ms": fr.get("whole_process_tree_cpu_ms"),
        }
    return comp


def run_coding_agent_comparison(
    args: argparse.Namespace, fixture_identities: Dict[str, Any]
) -> Tuple[str, Dict[str, Any]]:
    """EXP-VII-12 / EXP-VII-16: Matched stateful coding-agent workload with strict contract checks."""
    env = os.environ.copy()
    env["EXPENSIVE_TEST_KERNEL"] = args.kernel
    env["EXPENSIVE_TEST_INITRAMFS"] = args.initramfs
    env["EXPENSIVE_AGENT_DISK"] = args.disk

    t0 = time.perf_counter()
    exp_proc = subprocess.run(
        [args.expensive_coding_agent_bin],
        env=env,
        capture_output=True,
        text=True,
        timeout=args.timeout_secs,
    )
    exp_ms = (time.perf_counter() - t0) * 1000.0
    if exp_proc.returncode == 0:
        try:
            exp_report = json.loads(exp_proc.stdout)
            valid, errs = validate_coding_agent_report(exp_report, "expensive")
            exp_res: Dict[str, Any] = {
                "status": "PASS" if valid else "FAIL",
                "elapsed_ms": round(exp_ms, 3),
                "validation_errors": errs,
                "report": exp_report,
            }
        except json.JSONDecodeError as exc:
            exp_res = {"status": "FAIL", "error": f"invalid JSON: {exc}"}
    else:
        exp_res = {
            "status": "FAIL",
            "returncode": exp_proc.returncode,
            "stderr_tail": exp_proc.stderr[-1500:],
        }

    with tempfile.TemporaryDirectory(prefix="fc-coding-agent-") as tmp:
        fc_out = Path(tmp) / "fc_agent.json"
        t1 = time.perf_counter()
        fc_proc = subprocess.run(
            [
                sys.executable,
                args.firecracker_coding_agent_script,
                "--firecracker-bin",
                args.firecracker_resolved,
                "--kernel",
                args.kernel,
                "--initramfs",
                args.initramfs,
                "--disk",
                args.disk,
                "--output",
                str(fc_out),
            ],
            capture_output=True,
            text=True,
            timeout=args.timeout_secs,
        )
        fc_ms = (time.perf_counter() - t1) * 1000.0
        if fc_proc.returncode == 0 and fc_out.exists():
            try:
                fc_report = json.loads(fc_out.read_text(encoding="utf-8"))
                valid, errs = validate_coding_agent_report(fc_report, "firecracker")
                fc_res: Dict[str, Any] = {
                    "status": "PASS" if valid else "FAIL",
                    "elapsed_ms": round(fc_ms, 3),
                    "validation_errors": errs,
                    "report": fc_report,
                }
            except json.JSONDecodeError as exc:
                fc_res = {"status": "FAIL", "error": f"invalid JSON: {exc}"}
        else:
            fc_res = {
                "status": "FAIL",
                "returncode": fc_proc.returncode,
                "stderr_tail": fc_proc.stderr[-1500:],
            }

    overall = (
        "PASS"
        if (exp_res.get("status") == "PASS" and fc_res.get("status") == "PASS")
        else "FAIL"
    )
    payload = {
        "schema_version": SCHEMA_VERSION,
        "contract": "frontier-vii-matched-coding-agent-comparison",
        "workload": "coding-agent",
        "status": overall,
        "fixture_identities": fixture_identities,
        "expensive": exp_res,
        "firecracker": fc_res,
    }
    return overall, payload


def main() -> None:
    p = argparse.ArgumentParser(
        description="Matched warm-snapshot & coding-agent comparison (Expensive vs Firecracker)"
    )
    p.add_argument("--workload", choices=["warm-clone", "coding-agent"], default="warm-clone")
    p.add_argument("--expensive-warm-bench", default=None)
    p.add_argument("--expensive-cli", default=None)
    p.add_argument("--expensive-coding-agent-bin", default=None)
    p.add_argument(
        "--firecracker-coding-agent-script",
        default=str(Path(__file__).resolve().parent / "run-coding-agent-firecracker.py"),
    )
    p.add_argument("--firecracker-bin", default="firecracker")
    p.add_argument("--kernel", required=True)
    p.add_argument("--initramfs", required=True)
    p.add_argument("--disk", required=True)
    p.add_argument(
        "--fixture-manifest",
        default=None,
        help="Optional fixture provenance manifest JSON to strictly verify SHA-256, size, and role.",
    )
    p.add_argument("--clones", type=int, default=None)
    p.add_argument("--clones-list", default=None, help="Comma-separated worker counts, e.g. 1,4,8")
    p.add_argument("--mode", choices=["concurrent", "sequential"], default=None)
    p.add_argument(
        "--modes", default=None, help="Comma-separated modes, e.g. sequential,concurrent"
    )
    p.add_argument(
        "--isolation-profile", default="experimental", choices=["experimental", "production"]
    )
    p.add_argument(
        "--skip-controlled-memory",
        action="store_true",
        help="Skip the separate controlled resident-memory experiment (latency/throughput only).",
    )
    p.add_argument(
        "--strict-qualification",
        action="store_true",
        help="Require an approved --fixture-manifest with pinned artifact identities; exploratory runs are labeled separately.",
    )
    p.add_argument("--timeout-secs", type=int, default=180)
    p.add_argument("--out", default=None)
    args = p.parse_args()

    if args.strict_qualification and not args.fixture_manifest:
        incomplete = {
            "schema_version": SCHEMA_VERSION,
            "contract": f"frontier-vii-matched-{args.workload}-comparison",
            "run_mode": "strict_qualification",
            "workload": args.workload,
            "status": "INCOMPLETE",
            "functional_status": "NOT_RUN",
            "memory_qualification_status": "NOT_RUN",
            "comparative_qualification_status": "INCOMPLETE",
            "incompatibility_reason": "strict_qualification_requires_approved_fixture_manifest",
        }
        text_out = json.dumps(incomplete, indent=2)
        if args.out:
            Path(args.out).write_text(text_out + "\n", encoding="utf-8")
        print(text_out)
        sys.exit(1)

    check_prereqs(args)

    # EXP-VII-15: Verify fixture provenance and role compatibility before launching VMs
    compat_ok, fixture_identities, incompat_reason = validate_fixture_provenance(
        args.workload,
        Path(args.kernel),
        Path(args.initramfs),
        Path(args.disk),
        Path(args.fixture_manifest) if args.fixture_manifest else None,
    )
    if not compat_ok:
        incomplete = {
            "schema_version": SCHEMA_VERSION,
            "contract": f"frontier-vii-matched-{args.workload}-comparison",
            "workload": args.workload,
            "status": "INCOMPLETE",
            "incompatibility_reason": incompat_reason,
            "fixture_identities": fixture_identities,
        }
        text = json.dumps(incomplete, indent=2)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(text)
        sys.exit(1)

    if args.workload == "coding-agent":
        overall_status, output = run_coding_agent_comparison(args, fixture_identities)
    else:
        clones_list = (
            [int(x.strip()) for x in args.clones_list.split(",") if x.strip()]
            if args.clones_list
            else [args.clones if args.clones is not None else 4]
        )
        modes_list = (
            [m.strip() for m in args.modes.split(",") if m.strip()]
            if args.modes
            else [args.mode if args.mode is not None else "concurrent"]
        )

        runs: List[Dict[str, Any]] = []
        statuses: List[str] = []
        for mode in modes_list:
            for clones in clones_list:
                # EXP-VII-17: Run latency/whole-experiment comparison cleanly WITHOUT barrier contamination
                exp_result = run_expensive_warm(args, clones, mode, controlled_memory_phase=False)
                fc_result = run_firecracker_warm(args, clones, mode)

                # Separate controlled resident-memory phase (EXP-VII-14 / EXP-VII-17)
                if (
                    not args.skip_controlled_memory
                    and mode == "concurrent"
                    and args.isolation_profile != "production"
                ):
                    exp_crm_run = run_expensive_warm(
                        args, clones, mode, controlled_memory_phase=True
                    )
                    if isinstance(exp_crm_run.get("report"), dict):
                        exp_result["controlled_resident_memory"] = exp_crm_run["report"].get(
                            "controlled_resident_memory"
                        )
                    fc_result["controlled_resident_memory"] = (
                        run_firecracker_controlled_resident_memory(args, clones)
                    )

                if exp_result.get("status") == "PASS" and fc_result.get("status") == "PASS":
                    run_status = "PASS"
                elif (
                    exp_result.get("status") == "INCOMPLETE"
                    or fc_result.get("status") == "INCOMPLETE"
                ):
                    run_status = "INCOMPLETE"
                else:
                    run_status = "FAIL"
                statuses.append(run_status)
                runs.append(
                    {
                        "clones": clones,
                        "mode": mode,
                        "status": run_status,
                        "expensive": exp_result,
                        "firecracker": fc_result,
                        "comparison": build_comparison(exp_result, fc_result),
                    }
                )

        if all(s == "PASS" for s in statuses):
            overall_status = "PASS"
        elif any(s == "INCOMPLETE" for s in statuses) and not any(s == "FAIL" for s in statuses):
            overall_status = "INCOMPLETE"
        else:
            overall_status = "FAIL"

        run_mode = "strict_qualification" if args.strict_qualification else "exploratory"
        mem_statuses = [r["comparison"]["memory_qualification_status"] for r in runs]
        cmp_statuses = [r["comparison"]["comparative_qualification_status"] for r in runs]
        agg_mem_status = (
            "VALID" if (mem_statuses and all(s == "VALID" for s in mem_statuses))
            else ("NOT_RUN" if all(s == "NOT_RUN" for s in mem_statuses) else "INVALID")
        )
        agg_cmp_status = (
            "QUALIFIED" if (cmp_statuses and all(s == "QUALIFIED" for s in cmp_statuses))
            else ("OMITTED_METHODOLOGY_MISMATCH" if any(s == "OMITTED_METHODOLOGY_MISMATCH" for s in cmp_statuses) else "INCOMPLETE")
        )
        output = {
            "schema_version": SCHEMA_VERSION,
            "contract": "frontier-vii-matched-warm-comparison",
            "run_mode": run_mode,
            "workload": "warm-clone",
            "status": overall_status,
            "functional_status": overall_status,
            "memory_qualification_status": agg_mem_status,
            "comparative_qualification_status": agg_cmp_status,
            "isolation_profile": args.isolation_profile,
            "fixture_identities": fixture_identities,
            "runs": runs,
        }

    text = json.dumps(output, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    if overall_status != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()
