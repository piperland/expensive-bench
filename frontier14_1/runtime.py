from __future__ import annotations

import math
import os
import threading
import time
from pathlib import Path
from typing import Any

REQUIRED_CONTROLLERS = ("cpu", "memory", "io")
CGROUP_ROOT = Path("/sys/fs/cgroup")


def _tokens(path: Path) -> set[str]:
    return set(path.read_text(encoding="utf-8").split())


def _enable_subtree(path: Path) -> None:
    available = _tokens(path / "cgroup.controllers")
    missing = [name for name in REQUIRED_CONTROLLERS if name not in available]
    if missing:
        raise RuntimeError(f"required cgroup controllers unavailable at {path}: {missing}")
    enabled = _tokens(path / "cgroup.subtree_control")
    missing = [name for name in REQUIRED_CONTROLLERS if name not in enabled]
    if missing:
        with (path / "cgroup.subtree_control").open("w", encoding="ascii") as stream:
            stream.write(" ".join(f"+{name}" for name in missing) + "\n")
    enabled = _tokens(path / "cgroup.subtree_control")
    if not all(name in enabled for name in REQUIRED_CONTROLLERS):
        raise RuntimeError(f"cgroup subtree controllers failed to enable at {path}")


def prepare_trial_hierarchy(parent: Path, trial_id: str) -> dict[str, Any]:
    """Create a fresh trial-root/producer hierarchy; never reuse stale counters."""
    parent = parent.resolve()
    parent_ctrl = _tokens(parent / "cgroup.controllers")
    parent_sub = _tokens(parent / "cgroup.subtree_control")
    if not all(name in parent_ctrl and name in parent_sub for name in REQUIRED_CONTROLLERS):
        raise RuntimeError("delegated parent lacks cpu, memory, or io controller")
    root = parent / trial_id
    root.mkdir(parents=False, exist_ok=False)
    try:
        _enable_subtree(root)
        producer = root / "producer"
        producer.mkdir()
        root_ctrl = _tokens(root / "cgroup.controllers")
        producer_ctrl = _tokens(producer / "cgroup.controllers")
        if not all(name in root_ctrl for name in REQUIRED_CONTROLLERS):
            raise RuntimeError("trial root controller availability mismatch")
        if not all(name in producer_ctrl for name in REQUIRED_CONTROLLERS):
            raise RuntimeError("producer controller availability mismatch")
        if (root / "cgroup.procs").read_text(encoding="ascii").strip():
            raise RuntimeError("trial root unexpectedly contains a process")
    except Exception:
        try:
            (root / "producer").rmdir()
        except OSError:
            pass
        try:
            root.rmdir()
        except OSError:
            pass
        raise
    return {
        "hierarchy_verified": True,
        "parent_path": str(parent),
        "trial_root_path": str(root),
        "producer_path": str(producer),
        "parent_controllers": sorted(parent_ctrl),
        "parent_subtree_control": sorted(parent_sub),
        "trial_root_controllers": sorted(root_ctrl),
        "trial_root_subtree_control": sorted(_tokens(root / "cgroup.subtree_control")),
        "producer_controllers": sorted(producer_ctrl),
        "required_controllers": list(REQUIRED_CONTROLLERS),
    }


def parse_cpu_stat(text: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) != 2 or parts[0] in values or not parts[1].isdecimal():
            raise ValueError(f"invalid cpu.stat record: {line!r}")
        values[parts[0]] = int(parts[1])
    required = ("usage_usec", "user_usec", "system_usec")
    if any(key not in values for key in required):
        raise ValueError("cpu.stat lacks usage/user/system counters")
    return values


def parse_io_stat(text: str) -> tuple[int, int]:
    read_bytes = write_bytes = 0
    found_device = False
    found_read = False
    found_write = False
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) < 2 or ":" not in parts[0]:
            raise ValueError(f"invalid io.stat device record: {line!r}")
        found_device = True
        seen: set[str] = set()
        for token in parts[1:]:
            key, sep, value = token.partition("=")
            if not sep:
                raise ValueError(f"invalid io.stat counter: {token!r}")
            if key in seen:
                raise ValueError(f"duplicate io.stat counter {key!r}")
            seen.add(key)
            if key in ("rbytes", "wbytes"):
                if not value.isdecimal():
                    raise ValueError(f"invalid io.stat byte counter: {token!r}")
                parsed = int(value)
                if key == "rbytes":
                    read_bytes += parsed
                    found_read = True
                else:
                    write_bytes += parsed
                    found_write = True
    if not found_device or not found_read or not found_write:
        raise ValueError("io.stat lacks device, rbytes, or wbytes counters")
    return read_bytes, write_bytes


def _read_scope(path: Path, prefix: str = "") -> dict[str, int]:
    cpu = parse_cpu_stat((path / "cpu.stat").read_text(encoding="ascii"))
    peak_text = (path / "memory.peak").read_text(encoding="ascii").strip()
    if not peak_text.isdecimal() or int(peak_text) <= 0:
        raise ValueError(f"invalid memory.peak at {path}: {peak_text!r}")
    read_bytes, write_bytes = parse_io_stat((path / "io.stat").read_text(encoding="ascii"))
    return {
        f"{prefix}cpu_usage_usec": cpu["usage_usec"],
        f"{prefix}cpu_user_usec": cpu["user_usec"],
        f"{prefix}cpu_system_usec": cpu["system_usec"],
        f"{prefix}memory_peak_bytes": int(peak_text),
        f"{prefix}io_read_bytes": read_bytes,
        f"{prefix}io_write_bytes": write_bytes,
    }


def _read_current(path: Path) -> int:
    text = (path / "memory.current").read_text(encoding="ascii").strip()
    if not text.isdecimal():
        raise ValueError(f"invalid memory.current at {path}: {text!r}")
    return int(text)


def _proc_cgroup_path(pid: int) -> str | None:
    text = Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii")
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:]
    raise ValueError(f"PID {pid} has no unified cgroup membership")


def _proc_processes() -> dict[int, tuple[int, int, str]]:
    processes: dict[int, tuple[int, int, str]] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        pid = int(entry.name)
        try:
            stat = (entry / "stat").read_text(encoding="ascii")
        except (FileNotFoundError, ProcessLookupError):
            continue
        closing = stat.rfind(")")
        fields = stat[closing + 2 :].split() if closing >= 0 else []
        if len(fields) < 3 or len(fields[0]) != 1:
            raise ValueError(f"malformed /proc/{pid}/stat")
        try:
            processes[pid] = (int(fields[1]), int(fields[2]), fields[0])
        except ValueError as exc:
            raise ValueError(f"malformed parent/group PID in /proc/{pid}/stat") from exc
    return processes


def _process_group_ids(pgid: int) -> list[int]:
    return [pid for pid, (_, group, state) in _proc_processes().items() if group == pgid and state not in ("Z", "X")]


def _covers_cgroup(actual: str, expected: str) -> bool:
    return actual == expected or actual.startswith(expected.rstrip("/") + "/")


class HierarchySampler:
    """Bounded memory.current sampler and process-group containment monitor."""

    def __init__(self, root: Path, producer: Path, interval_ms: int = 25):
        if interval_ms < 5:
            raise ValueError("memory sampling interval must be at least 5 ms")
        self.root = root
        self.producer = producer
        self.interval = interval_ms / 1000.0
        self.samples_root: list[tuple[float, int]] = []
        self.samples_producer: list[tuple[float, int]] = []
        self.overhead_ms = 0.0
        self.errors: list[str] = []
        self.escaped_pids: set[int] = set()
        self.observed_pids: set[int] = set()
        self.placement_observations = 0
        self.pgid: int | None = None
        self.root_pid: int | None = None
        self.started = 0.0
        self.ended = 0.0
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.producer_cgroup = "/" + str(producer.resolve().relative_to(CGROUP_ROOT.resolve())).replace("\\", "/")

    def set_process_group(self, pgid: int) -> None:
        self.pgid = pgid
        self.root_pid = pgid
        self._check_processes()

    def start(self) -> None:
        if self.thread is not None:
            raise RuntimeError("sampler already started")
        if self.pgid is None or self.root_pid is None:
            raise RuntimeError("process group must be bound before sampling")
        self._sample()
        if self.errors or self.escaped_pids:
            raise RuntimeError("initial process containment or cgroup sample failed")
        if self.placement_observations <= 0:
            raise RuntimeError("process placement was not observed before execution release")
        if not self.samples_root or not self.samples_producer:
            raise RuntimeError("initial cgroup memory samples unavailable")
        self.started = self.samples_root[0][0]
        self.thread = threading.Thread(target=self._loop, name="frontier14-memory-sampler", daemon=True)
        self.thread.start()

    def _check_processes(self) -> None:
        if self.pgid is None or self.root_pid is None:
            return
        try:
            processes = _proc_processes()
            descendants = {self.root_pid}
            changed = True
            while changed:
                changed = False
                for pid, (ppid, _, state) in processes.items():
                    if state not in ("Z", "X") and ppid in descendants and pid not in descendants:
                        descendants.add(pid)
                        changed = True
            live_pids = {
                pid for pid, (_, group, state) in processes.items()
                if state not in ("Z", "X") and (group == self.pgid or pid in descendants or pid in self.observed_pids)
            }
            self.observed_pids.update(live_pids)
            for pid in sorted(live_pids):
                try:
                    actual = _proc_cgroup_path(pid)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                if not _covers_cgroup(actual, self.producer_cgroup):
                    self.escaped_pids.add(pid)
                else:
                    self.placement_observations += 1
        except Exception as exc:
            with self._lock:
                self.errors.append(f"process_containment_check:{type(exc).__name__}:{exc}")

    def _sample(self) -> None:
        before = time.monotonic()
        try:
            root_value = _read_current(self.root)
            producer_value = _read_current(self.producer)
            now = time.monotonic()
            with self._lock:
                self.samples_root.append((now, root_value))
                self.samples_producer.append((now, producer_value))
        except Exception as exc:
            with self._lock:
                self.errors.append(f"memory_current:{type(exc).__name__}:{exc}")
        self._check_processes()
        self.overhead_ms += (time.monotonic() - before) * 1000.0

    def _loop(self) -> None:
        while not self.stop_event.wait(self.interval):
            self._sample()

    def stop(self) -> dict[str, Any]:
        if self.thread is None:
            raise RuntimeError("sampler was not started")
        self.stop_event.set()
        self.thread.join(timeout=max(1.0, self.interval * 4))
        if self.thread.is_alive():
            with self._lock:
                self.errors.append("memory_sampler_thread_did_not_stop")
        self._sample()
        with self._lock:
            root_samples = list(self.samples_root)
            producer_samples = list(self.samples_producer)
            errors = list(self.errors)
        self.ended = root_samples[-1][0] if root_samples else 0.0
        return {
            "trial_start_monotonic_s": self.started,
            "trial_end_monotonic_s": self.ended,
            "root_samples": root_samples,
            "producer_samples": producer_samples,
            "sampling_overhead_ms": self.overhead_ms,
            "observed_pids": sorted(self.observed_pids),
            "placement_observations": self.placement_observations,
            "escaped_pids": sorted(self.escaped_pids),
            "errors": errors,
        }


def integrate_residency(samples: list[tuple[float, int]], start: float, end: float, max_gap_s: float) -> tuple[float, float]:
    duration = end - start
    if not math.isfinite(duration) or duration <= 0 or len(samples) < 2:
        raise ValueError("residency requires a positive interval and at least two samples")
    ordered = samples
    if not (math.isclose(ordered[0][0], start, abs_tol=1e-6) and math.isclose(ordered[-1][0], end, abs_tol=1e-6)):
        raise ValueError("residency sample endpoints do not match the measured interval")
    byte_seconds = 0.0
    covered = 0.0
    for (t0, b0), (t1, b1) in zip(ordered, ordered[1:]):
        if not (math.isfinite(t0) and math.isfinite(t1)) or t1 <= t0 or b0 < 0 or b1 < 0:
            raise ValueError("invalid memory.current sample ordering or value")
        left, right = max(t0, start), min(t1, end)
        if right <= left:
            continue
        if t1 - t0 <= max_gap_s:
            ratio_left = (left - t0) / (t1 - t0)
            ratio_right = (right - t0) / (t1 - t0)
            value_left = b0 + (b1 - b0) * ratio_left
            value_right = b0 + (b1 - b0) * ratio_right
            byte_seconds += 0.5 * (value_left + value_right) * (right - left)
            covered += right - left
    return byte_seconds / (1024 * 1024), min(1.0, covered / duration)


def collect_hierarchical_accounting(root: Path, producer: Path, sampler_receipt: dict[str, Any], wall_ms: float, interval_ms: int = 25) -> dict[str, Any]:
    if sampler_receipt.get("errors"):
        raise RuntimeError("sampler errors: " + "; ".join(sampler_receipt["errors"]))
    if sampler_receipt.get("escaped_pids"):
        raise RuntimeError(f"producer process escaped cgroup: {sampler_receipt['escaped_pids']}")
    if not sampler_receipt.get("observed_pids") or sampler_receipt.get("placement_observations", 0) <= 0:
        raise RuntimeError("producer process placement was never observed in the nested cgroup")
    start = float(sampler_receipt["trial_start_monotonic_s"])
    end = float(sampler_receipt["trial_end_monotonic_s"])
    measured_wall_ms = (end - start) * 1000.0
    if not math.isfinite(wall_ms) or wall_ms <= 0 or not math.isclose(wall_ms, measured_wall_ms, rel_tol=0.01, abs_tol=2.0):
        raise RuntimeError("sampler wall interval does not reconcile with the recorded measurement")
    max_gap = max(interval_ms / 1000.0 * 2.5, 0.03)
    root_res, root_cov = integrate_residency(sampler_receipt["root_samples"], start, end, max_gap)
    prod_res, prod_cov = integrate_residency(sampler_receipt["producer_samples"], start, end, max_gap)
    if min(root_cov, prod_cov) < 0.90:
        raise RuntimeError(f"memory sampling coverage below contract: root={root_cov:.4f} producer={prod_cov:.4f}")
    sampling_overhead = float(sampler_receipt["sampling_overhead_ms"])
    if not math.isfinite(sampling_overhead) or sampling_overhead < 0 or sampling_overhead / measured_wall_ms > 0.05:
        raise RuntimeError("memory sampling overhead exceeds the 5% measurement bound")
    root_values = _read_scope(root)
    producer_values = _read_scope(producer, "producer_")
    root_values.update({
        "memory_residency_mib_s": root_res,
        "memory_sample_coverage_ratio": root_cov,
        "memory_sampling_overhead_ms": float(sampler_receipt["sampling_overhead_ms"]),
        "wall_duration_ms": float(wall_ms),
    })
    producer_values.update({
        "producer_memory_residency_mib_s": prod_res,
        "producer_pid_placement_verified": True,
        "producer_escaped_pids": len(sampler_receipt["escaped_pids"]),
    })
    return {
        "hierarchy_verified": True,
        "trial_root": root_values,
        "nested_producer": producer_values,
        "scope_disclosure": "Cgroup resource counters cover the trial-root/producer hierarchy from post-placement sampler start through the final sample. Runner clone, cgroup setup/placement, independent host verification, and cgroup removal remain outside the cgroup. Outer end-to-end wall is measured separately; full lifecycle resource economics are not qualified.",
        "complete_lifecycle_economics_qualified": False,
    }


def cleanup_hierarchy(root: Path, producer: Path) -> dict[str, Any]:
    result = {"producer_removed": False, "trial_root_removed": False, "errors": []}
    for path, key in ((producer, "producer_removed"), (root, "trial_root_removed")):
        try:
            path.rmdir()
            result[key] = True
        except OSError as exc:
            result["errors"].append(f"{path}:{type(exc).__name__}:{exc}")
    return result
