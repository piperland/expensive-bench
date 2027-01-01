#!/usr/bin/env python3
"""Run deterministic CPU/memory sampling calibration cohorts and separate positive-control I/O qualification."""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "frontier13-calc-repo"))
sys.path.insert(0, str(REPO_ROOT / "frontier14_1"))

import runner as production_runner  # noqa: E402
from runtime import (  # noqa: E402
    HierarchySampler,
    cleanup_hierarchy,
    collect_hierarchical_accounting,
    collect_io_accounting,
    native_observer_provenance,
    prepare_trial_hierarchy,
    sampling_diagnostics,
)

INTERVAL_MS = 25
IO_POSITIVE_CONTROL_BYTES = 4 * 1024 * 1024  # 4 MiB aligned block I/O positive control
COHORTS = (
    {"name": "short_integration", "work_units": 64, "performance_gate": False, "minimum_observer_wall_ms": 0},
    {"name": "medium_fixed_work", "work_units": 512, "performance_gate": True, "minimum_observer_wall_ms": 250},
    {"name": "long_fixed_work", "work_units": 2048, "performance_gate": True, "minimum_observer_wall_ms": 1000},
)


def _command(work_units: int) -> list[str]:
    script = (
        "import hashlib,json; payload=bytes(1048576); digest=b''; "
        f"exec('for _ in range({work_units}):\\n digest=hashlib.sha256(payload + digest).digest()'); "
        "print('frontier-xiv1-fixed-work:' + json.dumps({'work_units': "
        f"{work_units}, 'sha256': digest.hex()" + "}))"
    )
    return [sys.executable, "-c", script]


def _io_positive_control_command(target_file: Path, size_bytes: int = IO_POSITIVE_CONTROL_BYTES) -> list[str]:
    """Build a noncompetitive subprocess command that executes genuine, attributable block I/O."""
    if size_bytes <= 0 or size_bytes % 4096 != 0:
        raise ValueError("size_bytes must be a positive multiple of 4096")
    script = f"""
import errno, hashlib, json, mmap, os, sys
from pathlib import Path

target = Path({str(target_file)!r})
size = {int(size_bytes)}
block = (b"FRONTIER-XIV1-IO-POSITIVE-CONTROL-" * 128)[:4096]
payload = block * (size // 4096)
expected_sha = hashlib.sha256(payload).hexdigest()
io_method = "o_direct"
fallback_reason = None

def _write_and_read_direct():
    o_direct = getattr(os, "O_DIRECT", 0)
    if not o_direct:
        raise OSError(errno.EOPNOTSUPP, "O_DIRECT unavailable on platform")
    wbuf = mmap.mmap(-1, size)
    try:
        wbuf[:] = payload
        fd = os.open(str(target), os.O_CREAT | os.O_WRONLY | os.O_TRUNC | o_direct, 0o600)
        try:
            written = 0
            mv = memoryview(wbuf)
            try:
                while written < size:
                    n = os.write(fd, mv[written:])
                    if n <= 0:
                        raise OSError("short direct write")
                    written += n
            finally:
                mv.release()
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        wbuf.close()

    rbuf = mmap.mmap(-1, size)
    try:
        fd = os.open(str(target), os.O_RDONLY | o_direct)
        try:
            total = 0
            mv = memoryview(rbuf)
            try:
                while total < size:
                    n = os.readv(fd, [mv[total:]])
                    if n == 0:
                        break
                    total += n
            finally:
                mv.release()
        finally:
            os.close(fd)
        actual_sha = hashlib.sha256(rbuf).hexdigest()
        return written, total, actual_sha
    finally:
        rbuf.close()

def _write_and_read_fadvise():
    fd = os.open(str(target), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        written = 0
        mv = memoryview(payload)
        try:
            while written < size:
                n = os.write(fd, mv[written:])
                if n <= 0:
                    raise OSError("short buffered write")
                written += n
        finally:
            mv.release()
        os.fsync(fd)
        if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
            os.posix_fadvise(fd, 0, size, os.POSIX_FADV_DONTNEED)
    finally:
        os.close(fd)
    fd = os.open(str(target), os.O_RDONLY)
    try:
        if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
            os.posix_fadvise(fd, 0, size, os.POSIX_FADV_DONTNEED)
        chunks = []
        total = 0
        while total < size:
            chunk = os.read(fd, min(65536, size - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    actual_sha = hashlib.sha256(b"".join(chunks)).hexdigest()
    return written, total, actual_sha

try:
    try:
        written, read_back, actual_sha = _write_and_read_direct()
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EOPNOTSUPP, errno.ENOSYS):
            raise
        io_method = "fsync_fadvise_dontneed"
        fallback_reason = f"{{type(exc).__name__}}:{{exc}}"
        written, read_back, actual_sha = _write_and_read_fadvise()
    st = os.stat(str(target))
    file_dev = f"{{os.major(st.st_dev)}}:{{os.minor(st.st_dev)}}"
    print("frontier-xiv1-io-positive-control:" + json.dumps({{
        "target_file": str(target),
        "file_st_dev": file_dev,
        "io_method": io_method,
        "fallback_reason": fallback_reason,
        "bytes_written": written,
        "bytes_read": read_back,
        "sha256": actual_sha,
        "sha256_verified": actual_sha == expected_sha and written == size and read_back == size,
    }}, sort_keys=True))
finally:
    try:
        target.unlink()
    except FileNotFoundError:
        pass
""".strip()
    return [sys.executable, "-c", script]


def describe_filesystem(path: Path) -> dict[str, Any]:
    """Return filesystem mount and device metadata for the benchmark I/O working directory."""
    resolved = path.resolve()
    st = os.stat(resolved)
    dev_id = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
    info: dict[str, Any] = {
        "work_dir": str(resolved),
        "st_dev": dev_id,
        "mount_point": None,
        "filesystem_type": None,
        "mount_source": None,
    }
    mountinfo = Path("/proc/self/mountinfo")
    if mountinfo.is_file():
        best_len = -1
        resolved_str = str(resolved)
        try:
            for line in mountinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                left, sep, right = line.partition(" - ")
                if not sep:
                    continue
                left_parts = left.split()
                right_parts = right.split()
                if len(left_parts) < 5 or len(right_parts) < 2:
                    continue
                mount_point = left_parts[4].replace("\\040", " ")
                if resolved_str == mount_point or resolved_str.startswith(mount_point.rstrip("/") + "/") or mount_point == "/":
                    if len(mount_point) > best_len:
                        best_len = len(mount_point)
                        info["mount_point"] = mount_point
                        info["filesystem_type"] = right_parts[0]
                        info["mount_source"] = right_parts[1]
        except OSError:
            pass
    return info


def _write_receipt(path: Path, receipt: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _run_cohort(parent: Path, cohort: dict[str, Any]) -> dict[str, Any]:
    name = "frontier14_" + cohort["name"] + "_" + uuid.uuid4().hex
    receipt: dict[str, Any] = {
        "cohort": cohort["name"],
        "cohort_role": "CPU_MEMORY_SAMPLING_CALIBRATION",
        "performance_gate": cohort["performance_gate"],
        "work_units": cohort["work_units"],
        "minimum_observer_wall_ms": cohort["minimum_observer_wall_ms"],
        "preflight_id": name,
        "engine_executed": False,
        "competitive_trial": False,
        "status": "FAILED",
        "failure_reasons": [],
        "sampling_diagnostics": {
            "sample_count": 0,
            "observer_wall_duration_ms": None,
            "sampling_overhead_ms": None,
            "sampling_overhead_ratio": None,
            "root_memory_sample_coverage_ratio": None,
            "producer_memory_sample_coverage_ratio": None,
            "failure_reasons": ["cohort_not_started"],
            "valid": False,
        },
    }
    hierarchy: dict[str, Any] | None = None
    hierarchy_cleanup: dict[str, Any] | None = None
    try:
        hierarchy = prepare_trial_hierarchy(parent, name)
        root = Path(hierarchy["trial_root_path"])
        producer = Path(hierarchy["producer_path"])
        sampler = HierarchySampler(root, producer, interval_ms=INTERVAL_MS)
        command = _command(cohort["work_units"])
        rc, timed_out, stdout, stderr, process_wall_ms, process_cleanup, placement = production_runner._run_in_cgroup(
            command,
            os.environ.copy(),
            producer,
            timeout_s=30,
            hierarchy_sampler=sampler,
        )
        sampler_receipt = process_cleanup.get("hierarchical_sampler_receipt")
        diagnostics = (
            sampling_diagnostics(sampler_receipt, INTERVAL_MS)
            if isinstance(sampler_receipt, dict)
            else dict(receipt["sampling_diagnostics"], failure_reasons=["sampler_receipt_missing"])
        )
        execution_failures: list[str] = []
        if rc != 0:
            execution_failures.append(f"subprocess_exit_code:{rc}")
        if timed_out:
            execution_failures.append("subprocess_timed_out")
        marker = "frontier-xiv1-fixed-work:"
        completion_record = None
        for line in reversed(stdout.splitlines()):
            if line.startswith(marker):
                try:
                    candidate = json.loads(line[len(marker):])
                except json.JSONDecodeError:
                    execution_failures.append("fixed_work_completion_record_invalid_json")
                else:
                    if (isinstance(candidate, dict)
                            and candidate.get("work_units") == cohort["work_units"]
                            and isinstance(candidate.get("sha256"), str)
                            and len(candidate["sha256"]) == 64
                            and all(char in "0123456789abcdef" for char in candidate["sha256"])):
                        completion_record = candidate
                    else:
                        execution_failures.append("fixed_work_completion_record_invalid")
                break
        if completion_record is None and not any(
            reason.startswith("fixed_work_completion_record_") for reason in execution_failures
        ):
            execution_failures.append("fixed_work_completion_marker_missing")
        if placement.get("placed") is not True or placement.get("proc_cgroup_match") is not True:
            execution_failures.append("producer_placement_not_verified")
        if process_cleanup.get("cleanup_confirmed") is not True:
            execution_failures.append("process_cleanup_not_verified")
        if diagnostics.get("sample_count", 0) < 2:
            execution_failures.append("insufficient_memory_samples")
        observer_wall_ms = diagnostics.get("observer_wall_duration_ms")
        if cohort["performance_gate"]:
            try:
                accounting = collect_hierarchical_accounting(
                    root,
                    producer,
                    sampler_receipt or {},
                    float((sampler_receipt or {}).get("trial_end_monotonic_s", 0.0)
                          - (sampler_receipt or {}).get("trial_start_monotonic_s", 0.0)) * 1000.0,
                    interval_ms=INTERVAL_MS,
                    require_positive_io=False,
                )
                receipt["accounting"] = accounting
                receipt["io_accounting"] = accounting.get("io_accounting")
            except Exception as exc:
                receipt["accounting_error"] = f"{type(exc).__name__}: {exc}"
                if hasattr(exc, "diagnostics"):
                    diagnostics = exc.diagnostics
                    receipt["io_accounting"] = diagnostics.get("io_accounting")
                execution_failures.append("sampling_accounting_gate_failed")
                execution_failures.extend(
                    f"sampling:{reason}" for reason in diagnostics.get("failure_reasons", [])
                )
            if not isinstance(observer_wall_ms, (int, float)) or observer_wall_ms < cohort["minimum_observer_wall_ms"]:
                execution_failures.append("empirical_calibration_window_below_minimum")
        else:
            receipt["classification"] = "INTEGRATION_ONLY_NOT_PERFORMANCE_QUALIFICATION"
            if not diagnostics.get("valid"):
                receipt["nonqualifying_timing_observation"] = "RECORDED_NOT_USED_AS_PERFORMANCE_GATE"
        receipt.update({
            "command": command,
            "completion_record": completion_record,
            "exit_code": rc,
            "timed_out": timed_out,
            "process_wall_ms": process_wall_ms,
            "stdout": stdout,
            "stderr": stderr,
            "placement": placement,
            "process_cleanup": process_cleanup,
            "sampler_receipt": sampler_receipt,
            "sampling_diagnostics": diagnostics,
            "hierarchy": hierarchy,
        })
        try:
            hierarchy_cleanup = cleanup_hierarchy(root, producer)
        except Exception as exc:
            hierarchy_cleanup = {
                "producer_removed": False,
                "trial_root_removed": False,
                "errors": [f"cleanup_exception:{type(exc).__name__}:{exc}"],
            }
        if hierarchy_cleanup.get("producer_removed") is not True or hierarchy_cleanup.get("trial_root_removed") is not True:
            execution_failures.append("hierarchy_cleanup_not_verified")
        if hierarchy_cleanup.get("errors"):
            execution_failures.extend(f"hierarchy_cleanup:{item}" for item in hierarchy_cleanup["errors"])
        receipt.update({
            "status": "PASS" if not execution_failures else "FAILED",
            "hierarchy_cleanup": hierarchy_cleanup,
            "failure_reasons": execution_failures,
        })
    except Exception as exc:
        receipt["error"] = f"{type(exc).__name__}: {exc}"
        receipt["failure_reasons"].append(f"preflight_exception:{type(exc).__name__}:{exc}")
        if hierarchy is not None and hierarchy_cleanup is None:
            try:
                hierarchy_cleanup = cleanup_hierarchy(
                    Path(hierarchy["trial_root_path"]), Path(hierarchy["producer_path"])
                )
            except Exception as cleanup_exc:
                hierarchy_cleanup = {
                    "producer_removed": False,
                    "trial_root_removed": False,
                    "errors": [f"cleanup_exception:{type(cleanup_exc).__name__}:{cleanup_exc}"],
                }
            receipt["hierarchy_cleanup"] = hierarchy_cleanup
        receipt["status"] = "FAILED"
    return receipt


def run_io_positive_control(
    parent: Path,
    work_dir: Path,
    size_bytes: int = IO_POSITIVE_CONTROL_BYTES,
) -> dict[str, Any]:
    """Run a dedicated noncompetitive positive-control I/O qualification on the benchmark filesystem."""
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    name = "frontier14_io_positive_control_" + uuid.uuid4().hex
    target_file = work_dir / f".{name}.bin"
    fs_info = describe_filesystem(work_dir)
    receipt: dict[str, Any] = {
        "cohort": "io_positive_control",
        "cohort_role": "POSITIVE_CONTROL_IO_QUALIFICATION",
        "preflight_id": name,
        "engine_executed": False,
        "competitive_trial": False,
        "requested_io_bytes": int(size_bytes),
        "filesystem": fs_info,
        "status": "FAILED",
        "failure_reasons": [],
        "io_accounting": None,
        "sampling_diagnostics": {
            "sample_count": 0,
            "observer_wall_duration_ms": None,
            "sampling_overhead_ms": None,
            "sampling_overhead_ratio": None,
            "root_memory_sample_coverage_ratio": None,
            "producer_memory_sample_coverage_ratio": None,
            "failure_reasons": ["io_positive_control_not_started"],
            "valid": False,
        },
    }
    hierarchy: dict[str, Any] | None = None
    hierarchy_cleanup: dict[str, Any] | None = None
    try:
        hierarchy = prepare_trial_hierarchy(parent, name)
        root = Path(hierarchy["trial_root_path"])
        producer = Path(hierarchy["producer_path"])
        sampler = HierarchySampler(root, producer, interval_ms=INTERVAL_MS)
        command = _io_positive_control_command(target_file, size_bytes)
        rc, timed_out, stdout, stderr, process_wall_ms, process_cleanup, placement = production_runner._run_in_cgroup(
            command,
            os.environ.copy(),
            producer,
            timeout_s=30,
            hierarchy_sampler=sampler,
        )
        sampler_receipt = process_cleanup.get("hierarchical_sampler_receipt")
        diagnostics = (
            sampling_diagnostics(sampler_receipt, INTERVAL_MS)
            if isinstance(sampler_receipt, dict)
            else dict(receipt["sampling_diagnostics"], failure_reasons=["sampler_receipt_missing"])
        )
        execution_failures: list[str] = []
        if rc != 0:
            execution_failures.append(f"subprocess_exit_code:{rc}")
        if timed_out:
            execution_failures.append("subprocess_timed_out")
        marker = "frontier-xiv1-io-positive-control:"
        completion_record = None
        for line in reversed(stdout.splitlines()):
            if line.startswith(marker):
                try:
                    candidate = json.loads(line[len(marker):])
                except json.JSONDecodeError:
                    execution_failures.append("io_positive_control_record_invalid_json")
                else:
                    if (
                        isinstance(candidate, dict)
                        and candidate.get("sha256_verified") is True
                        and candidate.get("bytes_written") == size_bytes
                        and candidate.get("bytes_read") == size_bytes
                    ):
                        completion_record = candidate
                    else:
                        execution_failures.append("io_positive_control_record_invalid")
                break
        if completion_record is None and not any(
            reason.startswith("io_positive_control_record_") for reason in execution_failures
        ):
            execution_failures.append("io_positive_control_marker_missing")
        if placement.get("placed") is not True or placement.get("proc_cgroup_match") is not True:
            execution_failures.append("producer_placement_not_verified")
        if process_cleanup.get("cleanup_confirmed") is not True:
            execution_failures.append("process_cleanup_not_verified")

        if isinstance(sampler_receipt, dict):
            if sampler_receipt.get("escaped_pids"):
                execution_failures.append("producer_process_escaped_cgroup")
            if sampler_receipt.get("errors"):
                execution_failures.extend(
                    f"sampler_error:{err}" for err in sampler_receipt.get("errors", [])
                )
            if not sampler_receipt.get("observed_pids") or sampler_receipt.get("placement_observations", 0) <= 0:
                execution_failures.append("producer_process_placement_not_observed")
        else:
            execution_failures.append("sampler_receipt_missing")

        root_values, producer_values, io_accounting = collect_io_accounting(
            root,
            producer,
            require_positive_io=True,
        )
        receipt["io_accounting"] = io_accounting
        if root_values is not None and producer_values is not None and io_accounting.get("reconciled") is True:
            receipt["accounting"] = {
                "hierarchy_verified": True,
                "trial_root": root_values,
                "nested_producer": producer_values,
                "io_accounting": io_accounting,
                "sampling_diagnostics": diagnostics,
                "observer_provenance": diagnostics.get("observer_provenance"),
                "complete_lifecycle_economics_qualified": False,
            }
        else:
            receipt["accounting_error"] = "; ".join(io_accounting.get("failure_reasons") or []) or "io_positive_control_failed"
            execution_failures.append("io_positive_control_accounting_gate_failed")
            execution_failures.extend(
                f"io_accounting:{reason}" for reason in io_accounting.get("failure_reasons", [])
            )

        receipt.update({
            "command": command,
            "completion_record": completion_record,
            "exit_code": rc,
            "timed_out": timed_out,
            "process_wall_ms": process_wall_ms,
            "stdout": stdout,
            "stderr": stderr,
            "placement": placement,
            "process_cleanup": process_cleanup,
            "sampler_receipt": sampler_receipt,
            "sampling_diagnostics": diagnostics,
            "hierarchy": hierarchy,
        })
        try:
            hierarchy_cleanup = cleanup_hierarchy(root, producer)
        except Exception as exc:
            hierarchy_cleanup = {
                "producer_removed": False,
                "trial_root_removed": False,
                "errors": [f"cleanup_exception:{type(exc).__name__}:{exc}"],
            }
        if hierarchy_cleanup.get("producer_removed") is not True or hierarchy_cleanup.get("trial_root_removed") is not True:
            execution_failures.append("hierarchy_cleanup_not_verified")
        if hierarchy_cleanup.get("errors"):
            execution_failures.extend(f"hierarchy_cleanup:{item}" for item in hierarchy_cleanup["errors"])
        receipt.update({
            "status": "PASS" if not execution_failures else "FAILED",
            "hierarchy_cleanup": hierarchy_cleanup,
            "failure_reasons": execution_failures,
        })
    except Exception as exc:
        receipt["error"] = f"{type(exc).__name__}: {exc}"
        receipt["failure_reasons"].append(f"io_positive_control_exception:{type(exc).__name__}:{exc}")
        if hierarchy is not None and hierarchy_cleanup is None:
            try:
                hierarchy_cleanup = cleanup_hierarchy(
                    Path(hierarchy["trial_root_path"]), Path(hierarchy["producer_path"])
                )
            except Exception as cleanup_exc:
                hierarchy_cleanup = {
                    "producer_removed": False,
                    "trial_root_removed": False,
                    "errors": [f"cleanup_exception:{type(cleanup_exc).__name__}:{cleanup_exc}"],
                }
            receipt["hierarchy_cleanup"] = hierarchy_cleanup
        receipt["status"] = "FAILED"
    finally:
        try:
            target_file.unlink()
        except FileNotFoundError:
            pass
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--io-work-dir",
        type=Path,
        default=None,
        help="Directory on the actual benchmark filesystem for the noncompetitive positive-control I/O test (defaults to output parent).",
    )
    args = parser.parse_args()
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    io_work_dir = (args.io_work_dir or output.parent).resolve()
    report: dict[str, Any] = {
        "status": "FAILED",
        "calibration_id": uuid.uuid4().hex,
        "parent": str(args.parent.resolve()),
        "io_work_dir": str(io_work_dir),
        "sample_interval_ms": INTERVAL_MS,
        "observer_provenance": native_observer_provenance(),
        "measurement_contract": {
            "max_sampling_overhead_ratio": 0.05,
            "min_memory_sample_coverage_ratio": 0.90,
            "short_integration_cohort_is_performance_qualifying": False,
            "fixed_work_calibration_is_separate_from_competitive_trials": True,
            "cpu_memory_sampling_calibration_separated_from_io_positive_control": True,
            "io_positive_control_is_noncompetitive": True,
        },
        "engine_executed": False,
        "competitive_trials_executed": 0,
        "cohorts": [],
        "io_positive_control": None,
        "failure_reasons": [],
    }
    for cohort in COHORTS:
        try:
            item = _run_cohort(args.parent, cohort)
        except Exception as exc:
            item = {
                "cohort": cohort["name"],
                "cohort_role": "CPU_MEMORY_SAMPLING_CALIBRATION",
                "performance_gate": cohort["performance_gate"],
                "work_units": cohort["work_units"],
                "engine_executed": False,
                "competitive_trial": False,
                "status": "FAILED",
                "sampling_diagnostics": {
                    "sample_count": 0,
                    "observer_wall_duration_ms": None,
                    "sampling_overhead_ms": None,
                    "sampling_overhead_ratio": None,
                    "root_memory_sample_coverage_ratio": None,
                    "producer_memory_sample_coverage_ratio": None,
                    "failure_reasons": ["cohort_runner_exception"],
                    "valid": False,
                },
                "failure_reasons": [f"cohort_runner_exception:{type(exc).__name__}:{exc}"],
            }
        report["cohorts"].append(item)
        _write_receipt(output, report)
        if item["status"] != "PASS":
            report["failure_reasons"].extend(
                f"{item['cohort']}:{reason}" for reason in item.get("failure_reasons", [])
            )
            if cohort["performance_gate"] or any(
                reason not in ("sampling_overhead_exceeds_5_percent",
                               "trial_root_memory_coverage_below_90_percent",
                               "producer_memory_coverage_below_90_percent")
                for reason in item.get("failure_reasons", [])
            ):
                break

    gate_cohorts = [item for item in report["cohorts"] if item.get("performance_gate")]
    required_count = sum(bool(item["performance_gate"]) for item in COHORTS)
    cohorts_passed = (
        len(gate_cohorts) == required_count
        and all(item["status"] == "PASS" for item in gate_cohorts)
        and all(item["status"] == "PASS" for item in report["cohorts"] if not item["performance_gate"])
    )

    if cohorts_passed:
        try:
            io_control = run_io_positive_control(args.parent, io_work_dir)
        except Exception as exc:
            io_control = {
                "cohort": "io_positive_control",
                "cohort_role": "POSITIVE_CONTROL_IO_QUALIFICATION",
                "engine_executed": False,
                "competitive_trial": False,
                "status": "FAILED",
                "failure_reasons": [f"io_positive_control_runner_exception:{type(exc).__name__}:{exc}"],
            }
        report["io_positive_control"] = io_control
        _write_receipt(output, report)
        if io_control.get("status") != "PASS":
            report["failure_reasons"].extend(
                f"io_positive_control:{reason}" for reason in io_control.get("failure_reasons", [])
            )

    io_passed = isinstance(report["io_positive_control"], dict) and report["io_positive_control"].get("status") == "PASS"
    report["status"] = "PASS" if (cohorts_passed and io_passed) else "FAILED"
    if report["status"] == "PASS":
        report["qualification"] = "PRETRIAL_CGROUP_CALIBRATION_AND_IO_POSITIVE_CONTROL_PASS"
    else:
        report["qualification"] = "NOT_ESTABLISHED"
        if not report["failure_reasons"]:
            report["failure_reasons"].append("one_or_more_calibration_or_io_gates_failed")
    _write_receipt(output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
