from __future__ import annotations

import atexit
import ctypes
import hashlib
import math
import os
import shutil
import stat as stat_mod
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

REQUIRED_CONTROLLERS = ("cpu", "memory", "io")
CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC_ROOT = Path("/proc")
_NATIVE_SOURCE = Path(__file__).resolve().with_name("_proc_observer.c")
_NATIVE_COMPILE_FLAGS = ("-std=c11", "-O3", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror")
_NATIVE_LOCK = threading.Lock()
_NATIVE_LOADED = False
_NATIVE_OBSERVER: _NativeObserver | None = None
_NATIVE_BUILD_ERROR: str | None = None
_NATIVE_PROVENANCE: dict[str, Any] = {
    "native_available": False,
    "source_path": str(_NATIVE_SOURCE),
    "source_sha256": None,
    "binary_sha256": None,
    "binary_verified": False,
    "private_build_dir_mode": None,
    "compiler_path": None,
    "compiler_version": None,
    "compile_flags": list(_NATIVE_COMPILE_FLAGS),
    "compile_elapsed_ms": None,
    "build_error": None,
}
_PRIVATE_BUILD_DIR: Path | None = None


def _cleanup_private_build_dir() -> None:
    global _PRIVATE_BUILD_DIR
    if _PRIVATE_BUILD_DIR is not None:
        shutil.rmtree(_PRIVATE_BUILD_DIR, ignore_errors=True)
        _PRIVATE_BUILD_DIR = None


atexit.register(_cleanup_private_build_dir)


class _StepStats(ctypes.Structure):
    _fields_ = [
        ("dir_entries_scanned", ctypes.c_int32),
        ("stat_files_read", ctypes.c_int32),
        ("cache_hits", ctypes.c_int32),
        ("cache_evictions", ctypes.c_int32),
        ("cgroup_files_read", ctypes.c_int32),
        ("error_code", ctypes.c_int32),
        ("error_pid", ctypes.c_int32),
        ("session_cache_active", ctypes.c_int32),
    ]


class _NativeObserver:
    def __init__(self, so_path: Path, provenance: dict[str, Any]):
        self.so_path = so_path
        self.provenance = dict(provenance)
        lib = ctypes.CDLL(str(so_path))
        lib.observer_cache_new.argtypes = []
        lib.observer_cache_new.restype = ctypes.c_void_p
        lib.observer_cache_free.argtypes = [ctypes.c_void_p]
        lib.observer_cache_free.restype = None
        lib.observer_check_containment.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int32,
            ctypes.c_int32,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_int32),
            ctypes.c_int32,
            ctypes.c_void_p,
            ctypes.c_int32,
            ctypes.POINTER(ctypes.c_int32),
            ctypes.POINTER(ctypes.c_int32),
            ctypes.POINTER(ctypes.c_int32),
            ctypes.POINTER(ctypes.c_int32),
            ctypes.POINTER(ctypes.c_int32),
            ctypes.c_int32,
            ctypes.POINTER(_StepStats),
        ]
        lib.observer_check_containment.restype = ctypes.c_int
        self._lib = lib

    def cache_new(self) -> ctypes.c_void_p:
        handle = self._lib.observer_cache_new()
        if not handle:
            raise MemoryError("native observer cache allocation failed")
        return handle

    def cache_free(self, handle: ctypes.c_void_p | None) -> None:
        if handle:
            self._lib.observer_cache_free(handle)

    def check_containment(
        self,
        proc_root_bytes: bytes,
        root_pid: int,
        pgid: int,
        expected_cgroup_bytes: bytes,
        observed_pids: set[int],
        cache_handle: ctypes.c_void_p | None,
        session_cache_mode: int,
        max_out: int = 4096,
    ) -> tuple[list[int], list[int], int, dict[str, int]]:
        obs_count = len(observed_pids)
        obs_arr = (ctypes.c_int32 * obs_count)(*sorted(observed_pids)) if obs_count else None
        live_buf = (ctypes.c_int32 * max_out)()
        esc_buf = (ctypes.c_int32 * max_out)()
        live_len = ctypes.c_int32(0)
        esc_len = ctypes.c_int32(0)
        placement_obs = ctypes.c_int32(0)
        stats = _StepStats()

        rc = self._lib.observer_check_containment(
            proc_root_bytes,
            int(root_pid),
            int(pgid),
            expected_cgroup_bytes,
            obs_arr,
            obs_count,
            cache_handle,
            int(session_cache_mode),
            live_buf,
            ctypes.byref(live_len),
            esc_buf,
            ctypes.byref(esc_len),
            ctypes.byref(placement_obs),
            max_out,
            ctypes.byref(stats),
        )
        stat_dict = {
            "dir_entries_scanned": int(stats.dir_entries_scanned),
            "stat_files_read": int(stats.stat_files_read),
            "cache_hits": int(stats.cache_hits),
            "cache_evictions": int(stats.cache_evictions),
            "cgroup_files_read": int(stats.cgroup_files_read),
            "session_cache_active": int(stats.session_cache_active),
        }
        if rc != 0:
            pid = int(stats.error_pid)
            if rc == -10:
                raise OSError("failed to open proc root directory")
            if rc == -11:
                raise OSError("failed to fdopendir proc root directory")
            if rc == -12:
                raise MemoryError("native proc observer allocation failed")
            if rc == -13:
                raise OSError("proc directory enumeration error during readdir")
            if rc == -22:
                raise ValueError(f"malformed /proc/{pid}/stat")
            if rc == -23:
                raise ValueError(f"PID {pid} has no unified cgroup membership")
            if rc in (-20, -21):
                raise OSError(f"failed reading /proc/{pid}/stat (rc={rc})")
            if rc == -24:
                raise OSError(f"failed reading /proc/{pid}/cgroup (rc={rc})")
            if rc == -25:
                raise OSError(f"truncated procfs read for PID {pid}")
            if rc in (-30, -31):
                raise RuntimeError(f"observer output buffer overflow (rc={rc}, max_out={max_out})")
            raise OSError(f"native proc observer error (rc={rc})")
        return (
            [int(live_buf[i]) for i in range(live_len.value)],
            [int(esc_buf[i]) for i in range(esc_len.value)],
            int(placement_obs.value),
            stat_dict,
        )


def _verify_compiled_binary(build_dir: Path, so_path: Path, expected_uid: int) -> str:
    """Verify private 0700 directory, non-symlink regular file ownership/mode, and return SHA-256."""
    dir_st = os.lstat(build_dir)
    if not stat_mod.S_ISDIR(dir_st.st_mode):
        raise PermissionError("observer build directory is not a directory")
    if dir_st.st_uid != expected_uid or stat_mod.S_IMODE(dir_st.st_mode) != 0o700:
        raise PermissionError(
            f"observer build directory must be owned by uid {expected_uid} with mode 0700"
        )
    o_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(so_path), o_flags)
    try:
        st = os.fstat(fd)
        if not stat_mod.S_ISREG(st.st_mode):
            raise PermissionError("compiled observer artifact is not a regular file")
        if st.st_uid != expected_uid:
            raise PermissionError(f"compiled observer artifact uid mismatch: {st.st_uid} != {expected_uid}")
        if stat_mod.S_IMODE(st.st_mode) & 0o022:
            raise PermissionError("compiled observer artifact is group- or world-writable")
        hasher = hashlib.sha256()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            hasher.update(chunk)
        digest = hasher.hexdigest()
    finally:
        os.close(fd)
    if len(digest) != 64:
        raise ValueError("compiled observer digest invalid")
    return digest


def native_observer_provenance() -> dict[str, Any]:
    """Return a copy of the compiled native observer provenance metadata."""
    load_native_observer()
    return dict(_NATIVE_PROVENANCE)


def load_native_observer() -> _NativeObserver | None:
    """Compile into a private 0700 directory, verify binary identity, and load the native C11 observer."""
    global _NATIVE_LOADED, _NATIVE_OBSERVER, _PRIVATE_BUILD_DIR, _NATIVE_BUILD_ERROR
    if _NATIVE_LOADED:
        return _NATIVE_OBSERVER
    with _NATIVE_LOCK:
        if _NATIVE_LOADED:
            return _NATIVE_OBSERVER
        _NATIVE_LOADED = True
        if os.name != "posix" or not _NATIVE_SOURCE.is_file():
            _NATIVE_PROVENANCE["build_error"] = "native_source_unavailable"
            return None
        try:
            src_bytes = _NATIVE_SOURCE.read_bytes()
            source_sha256 = hashlib.sha256(src_bytes).hexdigest()
            _NATIVE_PROVENANCE["source_sha256"] = source_sha256
            uid = os.getuid()
            compiler_path = shutil.which("cc")
            if not compiler_path:
                raise FileNotFoundError("cc compiler not found in PATH")
            _NATIVE_PROVENANCE["compiler_path"] = compiler_path
            ver = subprocess.run([compiler_path, "--version"], capture_output=True, text=True, check=False)
            if ver.returncode == 0 and ver.stdout:
                _NATIVE_PROVENANCE["compiler_version"] = ver.stdout.splitlines()[0].strip()

            build_dir = Path(tempfile.mkdtemp(prefix=f"frontier14_1_obs_{uid}_"))
            os.chmod(build_dir, 0o700)
            _PRIVATE_BUILD_DIR = build_dir
            _NATIVE_PROVENANCE["private_build_dir_mode"] = "0700"

            so_path = build_dir / f"proc_observer_{source_sha256[:16]}.so"
            t0 = time.monotonic()
            subprocess.run(
                [compiler_path, *_NATIVE_COMPILE_FLAGS, str(_NATIVE_SOURCE), "-o", str(so_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            os.chmod(so_path, 0o500)
            compile_ms = (time.monotonic() - t0) * 1000.0
            binary_sha256 = _verify_compiled_binary(build_dir, so_path, uid)
            _NATIVE_PROVENANCE.update({
                "native_available": True,
                "binary_sha256": binary_sha256,
                "binary_verified": True,
                "compile_elapsed_ms": round(compile_ms, 3),
                "build_error": None,
            })
            _NATIVE_OBSERVER = _NativeObserver(so_path, _NATIVE_PROVENANCE)
        except Exception as exc:
            _NATIVE_BUILD_ERROR = f"{type(exc).__name__}:{exc}"
            _NATIVE_PROVENANCE.update({
                "native_available": False,
                "binary_verified": False,
                "build_error": _NATIVE_BUILD_ERROR,
            })
            _NATIVE_OBSERVER = None
        return _NATIVE_OBSERVER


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


_IO_STAT_NUMERIC_KEYS = frozenset({"rbytes", "wbytes", "rios", "wios", "dbytes", "dios"})


def parse_io_stat_detailed(
    text: str,
    *,
    io_controller_verified: bool | None = None,
    allow_empty: bool = False,
) -> dict[str, Any]:
    """Parse cgroup v2 io.stat with strict per-device counter validation.

    Distinguishes legitimate zero activity (empty io.stat ONLY when the io
    controller is verified or allow_empty=True) from unavailable, malformed,
    or incomplete per-device accounting. Never silently substitutes zero.
    """
    if io_controller_verified is False:
        raise ValueError("io controller is unavailable in cgroup.controllers")
    read_bytes = 0
    write_bytes = 0
    devices: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        dev_id = parts[0]
        dev_parts = dev_id.split(":")
        if (
            len(parts) < 2
            or len(dev_parts) != 2
            or not dev_parts[0].isdecimal()
            or not dev_parts[1].isdecimal()
        ):
            raise ValueError(f"invalid io.stat device record: {line!r}")
        if dev_id in devices:
            raise ValueError(f"duplicate io.stat device record: {dev_id!r}")
        dev_counters: dict[str, Any] = {}
        for token in parts[1:]:
            key, sep, value = token.partition("=")
            if not sep or not key:
                raise ValueError(f"invalid io.stat counter: {token!r}")
            if key in dev_counters:
                raise ValueError(f"duplicate io.stat counter {key!r} on device {dev_id!r}")
            if key in _IO_STAT_NUMERIC_KEYS:
                if not value.isdecimal():
                    raise ValueError(f"invalid io.stat counter value for {dev_id}: {token!r}")
                dev_counters[key] = int(value)
            else:
                dev_counters[key] = int(value) if value.isdecimal() else value
        if "rbytes" not in dev_counters or "wbytes" not in dev_counters:
            raise ValueError(
                f"io.stat device {dev_id!r} lacks required rbytes or wbytes counters"
            )
        read_bytes += int(dev_counters["rbytes"])
        write_bytes += int(dev_counters["wbytes"])
        devices[dev_id] = dev_counters
    if not devices:
        if allow_empty or io_controller_verified is True:
            return {
                "status": "LEGITIMATE_ZERO_ACTIVITY",
                "read_bytes": 0,
                "write_bytes": 0,
                "device_ids": [],
                "devices": {},
                "raw_text": text,
            }
        raise ValueError("io.stat is empty without verified io controller availability")
    return {
        "status": "MEASURED",
        "read_bytes": read_bytes,
        "write_bytes": write_bytes,
        "device_ids": sorted(devices.keys()),
        "devices": devices,
        "raw_text": text,
    }


def parse_io_stat(text: str, *, allow_empty: bool = False) -> tuple[int, int]:
    parsed = parse_io_stat_detailed(text, allow_empty=allow_empty)
    return int(parsed["read_bytes"]), int(parsed["write_bytes"])


def _read_scope_detailed(
    path: Path,
    prefix: str = "",
    *,
    scope_name: str | None = None,
) -> tuple[dict[str, int] | None, dict[str, Any]]:
    scope = scope_name or ("nested_producer" if prefix else "trial_root")
    ctrl_path = path / "cgroup.controllers"
    controllers: list[str] | None = None
    io_controller_verified: bool | None = None
    failure_reasons: list[str] = []

    if ctrl_path.exists():
        try:
            controllers = sorted(_tokens(ctrl_path))
            io_controller_verified = "io" in controllers
        except OSError as exc:
            io_controller_verified = False
            failure_reasons.append(f"{scope}:cgroup_controllers_unreadable:{type(exc).__name__}:{exc}")

    io_path = path / "io.stat"
    io_stat_exists = io_path.exists()
    raw_io_stat: str | None = None
    io_status = "UNAVAILABLE"
    io_read_bytes: int | None = None
    io_write_bytes: int | None = None
    device_ids: list[str] = []
    devices: dict[str, dict[str, Any]] = {}

    if io_controller_verified is False:
        io_status = "UNAVAILABLE_IO_CONTROLLER"
        if not failure_reasons:
            failure_reasons.append(f"{scope}:io_controller_unavailable")
        if io_stat_exists:
            try:
                raw_io_stat = io_path.read_text(encoding="ascii")
            except OSError:
                raw_io_stat = None
    elif not io_stat_exists:
        io_status = "UNAVAILABLE_IO_STAT_MISSING"
        failure_reasons.append(f"{scope}:io_stat_missing")
    else:
        try:
            raw_io_stat = io_path.read_text(encoding="ascii")
        except OSError as exc:
            io_status = "UNAVAILABLE_IO_STAT_UNREADABLE"
            failure_reasons.append(f"{scope}:io_stat_unreadable:{type(exc).__name__}:{exc}")
        else:
            try:
                parsed_io = parse_io_stat_detailed(
                    raw_io_stat,
                    io_controller_verified=io_controller_verified,
                    allow_empty=(io_controller_verified is True),
                )
                io_status = str(parsed_io["status"])
                io_read_bytes = int(parsed_io["read_bytes"])
                io_write_bytes = int(parsed_io["write_bytes"])
                device_ids = list(parsed_io["device_ids"])
                devices = dict(parsed_io["devices"])
            except ValueError as exc:
                io_status = "MALFORMED_OR_INCOMPLETE_IO_STAT"
                failure_reasons.append(f"{scope}:io_stat_invalid:{exc}")

    io_snapshot: dict[str, Any] = {
        "scope": scope,
        "path": str(path),
        "controllers": controllers,
        "io_controller_verified": io_controller_verified,
        "io_stat_exists": io_stat_exists,
        "status": io_status,
        "raw_io_stat": raw_io_stat,
        "read_bytes": io_read_bytes,
        "write_bytes": io_write_bytes,
        "device_ids": device_ids,
        "devices": devices,
        "failure_reasons": list(failure_reasons),
    }

    cpu: dict[str, int] | None = None
    try:
        cpu = parse_cpu_stat((path / "cpu.stat").read_text(encoding="ascii"))
    except Exception as exc:
        failure_reasons.append(f"{scope}:cpu_stat_invalid:{type(exc).__name__}:{exc}")

    peak_bytes: int | None = None
    try:
        peak_text = (path / "memory.peak").read_text(encoding="ascii").strip()
        if not peak_text.isdecimal() or int(peak_text) <= 0:
            raise ValueError(f"invalid memory.peak at {path}: {peak_text!r}")
        peak_bytes = int(peak_text)
    except Exception as exc:
        failure_reasons.append(f"{scope}:memory_peak_invalid:{type(exc).__name__}:{exc}")

    io_snapshot["failure_reasons"] = list(failure_reasons)
    if failure_reasons or cpu is None or peak_bytes is None or io_read_bytes is None or io_write_bytes is None:
        return None, io_snapshot
    return {
        f"{prefix}cpu_usage_usec": cpu["usage_usec"],
        f"{prefix}cpu_user_usec": cpu["user_usec"],
        f"{prefix}cpu_system_usec": cpu["system_usec"],
        f"{prefix}memory_peak_bytes": peak_bytes,
        f"{prefix}io_read_bytes": io_read_bytes,
        f"{prefix}io_write_bytes": io_write_bytes,
    }, io_snapshot


def _read_scope(path: Path, prefix: str = "") -> dict[str, int]:
    metrics, snapshot = _read_scope_detailed(path, prefix)
    if metrics is None:
        detail = "; ".join(snapshot.get("failure_reasons") or []) or f"failed reading scope {path}"
        raise ValueError(detail)
    return metrics


def _read_all_fd(fd: int, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        chunk = os.read(fd, min(4096, max_bytes - total))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
    if os.read(fd, 1):
        raise OSError(f"truncated read for {label} (exceeded {max_bytes} bytes)")
    return b"".join(chunks)


def _read_current(path: Path) -> int:
    fd = os.open(str(path / "memory.current"), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        raw = _read_all_fd(fd, 64, str(path / "memory.current"))
    finally:
        os.close(fd)
    text = raw.decode("ascii").strip()
    if not text or not text.isdecimal():
        raise ValueError(f"invalid memory.current at {path}: {text!r}")
    return int(text)


def _read_current_fd(fd: int, path: Path) -> int:
    raw = os.pread(fd, 64, 0)
    if not raw or len(raw) >= 64:
        raise ValueError(f"invalid or truncated memory.current at {path}: {raw!r}")
    text = raw.decode("ascii").strip()
    if not text or not text.isdecimal():
        raise ValueError(f"invalid memory.current at {path}: {text!r}")
    return int(text)


def _proc_cgroup_path(pid: int, proc_root: Path = PROC_ROOT) -> str | None:
    fd = os.open(f"{proc_root}/{pid}/cgroup", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        raw = _read_all_fd(fd, 65536, f"{proc_root}/{pid}/cgroup")
    finally:
        os.close(fd)
    text = raw.decode("ascii")
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:]
    raise ValueError(f"PID {pid} has no unified cgroup membership")


def _proc_processes(proc_root: Path = PROC_ROOT) -> dict[int, tuple[int, int, str]]:
    processes: dict[int, tuple[int, int, str]] = {}
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    o_ro = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    proc_fd = os.open(str(proc_root), flags)
    try:
        with os.scandir(proc_fd) as entries:
            for entry in entries:
                name = entry.name
                if not name.isdecimal():
                    continue
                pid = int(name)
                try:
                    fd = os.open(f"{name}/stat", o_ro, dir_fd=proc_fd)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                try:
                    raw = _read_all_fd(fd, 4096, f"{proc_root}/{pid}/stat")
                except (FileNotFoundError, ProcessLookupError):
                    continue
                finally:
                    os.close(fd)
                closing = raw.rfind(b")")
                fields = raw[closing + 2 :].split(None, 4) if closing >= 0 else []
                if len(fields) < 3 or len(fields[0]) != 1:
                    raise ValueError(f"malformed /proc/{pid}/stat")
                try:
                    processes[pid] = (int(fields[1]), int(fields[2]), fields[0].decode("ascii"))
                except ValueError as exc:
                    raise ValueError(f"malformed parent/group PID in /proc/{pid}/stat") from exc
    finally:
        os.close(proc_fd)
    return processes


_DEFAULT_PROC_PROCESSES = _proc_processes
_DEFAULT_PROC_CGROUP_PATH = _proc_cgroup_path


def _process_group_ids(pgid: int) -> list[int]:
    return [pid for pid, (_, group, state) in _proc_processes().items() if group == pgid and state not in ("Z", "X")]


def _covers_cgroup(actual: str, expected: str) -> bool:
    return actual == expected or actual.startswith(expected.rstrip("/") + "/")


class HierarchySampler:
    """Bounded memory.current sampler and process-group containment monitor."""

    def __init__(
        self,
        root: Path,
        producer: Path,
        interval_ms: int = 25,
        *,
        proc_root: Path | None = None,
        use_native: bool = True,
        session_cache_mode: int = 1,
    ):
        if interval_ms < 5:
            raise ValueError("memory sampling interval must be at least 5 ms")
        self.root = root
        self.producer = producer
        self.interval = interval_ms / 1000.0
        self.proc_root = proc_root if proc_root is not None else PROC_ROOT
        self._proc_root_bytes = os.fsencode(str(self.proc_root))
        self._use_native = bool(use_native)
        self._session_cache_mode = int(session_cache_mode)
        self.samples_root: list[tuple[float, int]] = []
        self.samples_producer: list[tuple[float, int]] = []
        self.overhead_ms = 0.0
        self.cgroup_read_overhead_ms = 0.0
        self.containment_check_overhead_ms = 0.0
        self.sampling_control_overhead_ms = 0.0
        self.errors: list[str] = []
        self.escaped_pids: set[int] = set()
        self.observed_pids: set[int] = set()
        self.placement_observations = 0
        self.pgid: int | None = None
        self.root_pid: int | None = None
        self.observer_started = 0.0
        self.observer_ended = 0.0
        self.started = 0.0
        self.ended = 0.0
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.producer_cgroup = "/" + str(producer.resolve().relative_to(CGROUP_ROOT.resolve())).replace("\\", "/")
        self._producer_cgroup_bytes = self.producer_cgroup.encode("utf-8")
        self._root_mem_fd: int | None = None
        self._producer_mem_fd: int | None = None
        self._native_lib: _NativeObserver | None = load_native_observer() if self._use_native else None
        self._native_cache: ctypes.c_void_p | None = (
            self._native_lib.cache_new() if self._native_lib is not None else None
        )
        self.observer_backend = "uninitialized"
        self.observer_stats: dict[str, int] = {
            "dir_entries_scanned": 0,
            "stat_files_read": 0,
            "cache_hits": 0,
            "cache_evictions": 0,
            "cgroup_files_read": 0,
            "full_scans": 0,
        }

    def __del__(self) -> None:
        self._release_resources()

    def _release_resources(self) -> None:
        if getattr(self, "_root_mem_fd", None) is not None:
            try:
                os.close(self._root_mem_fd)
            except OSError:
                pass
            self._root_mem_fd = None
        if getattr(self, "_producer_mem_fd", None) is not None:
            try:
                os.close(self._producer_mem_fd)
            except OSError:
                pass
            self._producer_mem_fd = None
        if getattr(self, "_native_cache", None) is not None and getattr(self, "_native_lib", None) is not None:
            try:
                self._native_lib.cache_free(self._native_cache)
            except Exception:
                pass
            self._native_cache = None

    def _build_provenance(self) -> dict[str, Any]:
        base = dict(_NATIVE_PROVENANCE)
        base["backend"] = self.observer_backend
        base["session_cache_mode_configured"] = self._session_cache_mode
        return base

    def set_process_group(self, pgid: int) -> None:
        self.pgid = pgid
        self.root_pid = pgid

    def _open_memory_fds(self) -> None:
        o_ro = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if self._root_mem_fd is None:
            self._root_mem_fd = os.open(str(self.root / "memory.current"), o_ro)
        if self._producer_mem_fd is None:
            self._producer_mem_fd = os.open(str(self.producer / "memory.current"), o_ro)

    def start(self) -> None:
        if self.thread is not None:
            raise RuntimeError("sampler already started")
        if self.pgid is None or self.root_pid is None:
            raise RuntimeError("process group must be bound before sampling")
        self.observer_started = time.monotonic()
        try:
            self._open_memory_fds()
        except Exception as exc:
            with self._lock:
                self.errors.append(f"memory_current_open:{type(exc).__name__}:{exc}")
        self._sample()
        if self.errors or self.escaped_pids:
            self._release_resources()
            raise RuntimeError("initial process containment or cgroup sample failed")
        if self.placement_observations <= 0:
            self._release_resources()
            raise RuntimeError("process placement was not observed before execution release")
        if not self.samples_root or not self.samples_producer:
            self._release_resources()
            raise RuntimeError("initial cgroup memory samples unavailable")
        self.started = self.samples_root[0][0]
        self.thread = threading.Thread(target=self._loop, name="frontier14-memory-sampler", daemon=True)
        self.thread.start()

    def _use_native_fast_path(self) -> bool:
        return (
            self._use_native
            and self._native_lib is not None
            and _proc_processes is _DEFAULT_PROC_PROCESSES
            and _proc_cgroup_path is _DEFAULT_PROC_CGROUP_PATH
        )

    def _check_processes_python(self) -> None:
        is_patched = (
            _proc_processes is not _DEFAULT_PROC_PROCESSES
            or _proc_cgroup_path is not _DEFAULT_PROC_CGROUP_PATH
        )
        self.observer_backend = "python_patched" if is_patched else "python_scandir"
        processes = (
            _proc_processes()
            if _proc_processes is not _DEFAULT_PROC_PROCESSES or self.proc_root == PROC_ROOT
            else _proc_processes(self.proc_root)
        )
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
        self.observer_stats["stat_files_read"] += len(processes)
        self.observer_stats["dir_entries_scanned"] += len(processes)
        self.observer_stats["full_scans"] += 1
        for pid in sorted(live_pids):
            try:
                actual = (
                    _proc_cgroup_path(pid)
                    if _proc_cgroup_path is not _DEFAULT_PROC_CGROUP_PATH or self.proc_root == PROC_ROOT
                    else _proc_cgroup_path(pid, self.proc_root)
                )
            except (FileNotFoundError, ProcessLookupError):
                continue
            self.observer_stats["cgroup_files_read"] += 1
            if not _covers_cgroup(actual, self.producer_cgroup):
                self.escaped_pids.add(pid)
            else:
                self.placement_observations += 1

    def _check_processes(self, *, force_full_scan: bool = False) -> None:
        if self.pgid is None or self.root_pid is None:
            return
        try:
            if self._use_native_fast_path():
                cache_mode = 0 if force_full_scan else self._session_cache_mode
                live_pids, escaped_pids, placement_obs, stats = self._native_lib.check_containment(
                    self._proc_root_bytes,
                    self.root_pid,
                    self.pgid,
                    self._producer_cgroup_bytes,
                    self.observed_pids,
                    None if force_full_scan else self._native_cache,
                    cache_mode,
                )
                if not force_full_scan:
                    self.observer_backend = (
                        "native_c_session_cached" if stats["session_cache_active"] else "native_c_full_scan"
                    )
                elif self.observer_backend == "uninitialized":
                    self.observer_backend = "native_c_full_scan"
                if force_full_scan or not stats["session_cache_active"] or stats["cache_hits"] == 0:
                    self.observer_stats["full_scans"] += 1
                self.observed_pids.update(live_pids)
                self.escaped_pids.update(escaped_pids)
                self.placement_observations += placement_obs
                for key in ("dir_entries_scanned", "stat_files_read", "cache_hits", "cache_evictions", "cgroup_files_read"):
                    self.observer_stats[key] += stats[key]
            else:
                self._check_processes_python()
        except Exception as exc:
            with self._lock:
                self.errors.append(f"process_containment_check:{type(exc).__name__}:{exc}")

    def _sample(self, *, force_full_scan: bool = False) -> None:
        sample_started = time.monotonic()
        read_started = sample_started
        try:
            if self._root_mem_fd is not None and self._producer_mem_fd is not None:
                root_value = _read_current_fd(self._root_mem_fd, self.root)
                producer_value = _read_current_fd(self._producer_mem_fd, self.producer)
            else:
                root_value = _read_current(self.root)
                producer_value = _read_current(self.producer)
            sample_timestamp = time.monotonic()
            with self._lock:
                self.samples_root.append((sample_timestamp, root_value))
                self.samples_producer.append((sample_timestamp, producer_value))
        except Exception as exc:
            sample_timestamp = time.monotonic()
            with self._lock:
                self.errors.append(f"memory_current:{type(exc).__name__}:{exc}")
        read_elapsed_ms = (time.monotonic() - read_started) * 1000.0
        check_started = time.monotonic()
        self._check_processes(force_full_scan=force_full_scan)
        check_elapsed_ms = (time.monotonic() - check_started) * 1000.0
        sample_elapsed_ms = (time.monotonic() - sample_started) * 1000.0
        control_elapsed_ms = max(0.0, sample_elapsed_ms - read_elapsed_ms - check_elapsed_ms)
        with self._lock:
            self.cgroup_read_overhead_ms += read_elapsed_ms
            self.containment_check_overhead_ms += check_elapsed_ms
            self.sampling_control_overhead_ms += control_elapsed_ms
            self.overhead_ms += sample_elapsed_ms
            if not self.started and self.samples_root:
                self.started = self.samples_root[0][0]
            self.ended = sample_timestamp if self.samples_root else 0.0
        self.observer_ended = time.monotonic()

    def _loop(self) -> None:
        while not self.stop_event.wait(self.interval):
            self._sample()

    def stop(self) -> dict[str, Any]:
        if self.thread is None:
            self._release_resources()
            receipt = {
                "trial_start_monotonic_s": self.started,
                "trial_end_monotonic_s": self.ended,
                "observer_start_monotonic_s": self.observer_started,
                "observer_end_monotonic_s": self.observer_ended,
                "root_samples": list(self.samples_root),
                "producer_samples": list(self.samples_producer),
                "root_sample_count": len(self.samples_root),
                "producer_sample_count": len(self.samples_producer),
                "sample_count": len(self.samples_root),
                "sampling_overhead_ms": self.overhead_ms,
                "overhead_components_ms": {
                    "cgroup_reads": self.cgroup_read_overhead_ms,
                    "process_containment_checks": self.containment_check_overhead_ms,
                    "sampling_control_and_bookkeeping": self.sampling_control_overhead_ms,
                },
                "observer_backend": self.observer_backend,
                "observer_provenance": self._build_provenance(),
                "observer_stats": dict(self.observer_stats),
                "observed_pids": sorted(self.observed_pids),
                "placement_observations": self.placement_observations,
                "escaped_pids": sorted(self.escaped_pids),
                "errors": [*self.errors, "sampler_not_started"],
            }
            receipt["sampling_diagnostics"] = sampling_diagnostics(receipt, int(self.interval * 1000))
            return receipt
        self.stop_event.set()
        self.thread.join(timeout=max(1.0, self.interval * 4))
        if self.thread.is_alive():
            with self._lock:
                self.errors.append("memory_sampler_thread_did_not_stop")
        # Final sample always executes a full uncached containment scan for terminal reconciliation.
        self._sample(force_full_scan=True)
        self._release_resources()
        with self._lock:
            root_samples = list(self.samples_root)
            producer_samples = list(self.samples_producer)
            errors = list(self.errors)
        observer_end = self.observer_ended or time.monotonic()
        receipt = {
            "trial_start_monotonic_s": root_samples[0][0] if root_samples else 0.0,
            "trial_end_monotonic_s": root_samples[-1][0] if root_samples else 0.0,
            "observer_start_monotonic_s": self.observer_started,
            "observer_end_monotonic_s": observer_end,
            "root_samples": root_samples,
            "producer_samples": producer_samples,
            "root_sample_count": len(root_samples),
            "producer_sample_count": len(producer_samples),
            "sample_count": len(root_samples),
            "sampling_overhead_ms": self.overhead_ms,
            "overhead_components_ms": {
                "cgroup_reads": self.cgroup_read_overhead_ms,
                "process_containment_checks": self.containment_check_overhead_ms,
                "sampling_control_and_bookkeeping": self.sampling_control_overhead_ms,
            },
            "observer_backend": self.observer_backend,
            "observer_provenance": self._build_provenance(),
            "observer_stats": dict(self.observer_stats),
            "observed_pids": sorted(self.observed_pids),
            "placement_observations": self.placement_observations,
            "escaped_pids": sorted(self.escaped_pids),
            "errors": errors,
        }
        receipt["sampling_diagnostics"] = sampling_diagnostics(receipt, int(self.interval * 1000))
        return receipt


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


class SamplingAccountingError(RuntimeError):
    def __init__(self, message: str, diagnostics: dict[str, Any]):
        super().__init__(message)
        self.diagnostics = diagnostics


def validate_sampling_bounds(
    overhead_ms: float,
    observer_wall_ms: float,
    root_coverage_ratio: float,
    producer_coverage_ratio: float,
) -> dict[str, Any]:
    reasons: list[str] = []
    values = (overhead_ms, observer_wall_ms, root_coverage_ratio, producer_coverage_ratio)
    if not all(math.isfinite(value) for value in values):
        reasons.append("sampling_measurement_non_finite")
    if overhead_ms < 0 or observer_wall_ms <= 0:
        reasons.append("sampling_measurement_out_of_range")
    ratio = overhead_ms / observer_wall_ms if observer_wall_ms > 0 else None
    if ratio is not None and ratio > 0.05:
        reasons.append("sampling_overhead_exceeds_5_percent")
    if root_coverage_ratio < 0.90:
        reasons.append("trial_root_memory_coverage_below_90_percent")
    if producer_coverage_ratio < 0.90:
        reasons.append("producer_memory_coverage_below_90_percent")
    return {
        "sampling_overhead_ratio": ratio,
        "max_sampling_overhead_ratio": 0.05,
        "min_memory_sample_coverage_ratio": 0.90,
        "valid": not reasons,
        "failure_reasons": reasons,
    }


def sampling_diagnostics(sampler_receipt: dict[str, Any], interval_ms: int = 25) -> dict[str, Any]:
    root_samples = sampler_receipt.get("root_samples") if isinstance(sampler_receipt.get("root_samples"), list) else []
    producer_samples = sampler_receipt.get("producer_samples") if isinstance(sampler_receipt.get("producer_samples"), list) else []
    overhead = sampler_receipt.get("sampling_overhead_ms")
    observer_start = sampler_receipt.get("observer_start_monotonic_s")
    observer_end = sampler_receipt.get("observer_end_monotonic_s")
    observer_wall_ms = None
    if isinstance(observer_start, (int, float)) and isinstance(observer_end, (int, float)):
        observer_wall_ms = (float(observer_end) - float(observer_start)) * 1000.0
    diagnostics: dict[str, Any] = {
        "sample_count": len(root_samples),
        "root_sample_count": len(root_samples),
        "producer_sample_count": len(producer_samples),
        "memory_sample_window_ms": None,
        "observer_wall_duration_ms": observer_wall_ms,
        "sampling_overhead_ms": overhead,
        "sampling_overhead_ratio": None,
        "root_memory_sample_coverage_ratio": None,
        "producer_memory_sample_coverage_ratio": None,
        "root_memory_residency_mib_s": None,
        "producer_memory_residency_mib_s": None,
        "overhead_components_ms": sampler_receipt.get("overhead_components_ms"),
        "observer_backend": sampler_receipt.get("observer_backend"),
        "observer_provenance": sampler_receipt.get("observer_provenance"),
        "observer_stats": sampler_receipt.get("observer_stats"),
        "failure_reasons": list(sampler_receipt.get("errors") or []),
        "valid": False,
    }
    if sampler_receipt.get("escaped_pids"):
        diagnostics["failure_reasons"].append("producer_process_escaped_cgroup")
    if not sampler_receipt.get("observed_pids") or sampler_receipt.get("placement_observations", 0) <= 0:
        diagnostics["failure_reasons"].append("producer_process_placement_not_observed")
    if not root_samples or not producer_samples:
        diagnostics["failure_reasons"].append("memory_samples_missing")
        return diagnostics
    try:
        start = float(sampler_receipt["trial_start_monotonic_s"])
        end = float(sampler_receipt["trial_end_monotonic_s"])
        diagnostics["memory_sample_window_ms"] = (end - start) * 1000.0
        max_gap = max(interval_ms / 1000.0 * 2.5, 0.03)
        root_res, root_cov = integrate_residency(root_samples, start, end, max_gap)
        producer_res, producer_cov = integrate_residency(producer_samples, start, end, max_gap)
        diagnostics["root_memory_sample_coverage_ratio"] = root_cov
        diagnostics["producer_memory_sample_coverage_ratio"] = producer_cov
        diagnostics["root_memory_residency_mib_s"] = root_res
        diagnostics["producer_memory_residency_mib_s"] = producer_res
    except Exception as exc:
        diagnostics["failure_reasons"].append(f"memory_residency:{type(exc).__name__}:{exc}")
        return diagnostics
    if not isinstance(overhead, (int, float)) or isinstance(overhead, bool):
        diagnostics["failure_reasons"].append("sampling_overhead_missing_or_invalid")
        return diagnostics
    if not isinstance(observer_wall_ms, (int, float)) or isinstance(observer_wall_ms, bool):
        diagnostics["failure_reasons"].append("observer_wall_duration_missing_or_invalid")
        return diagnostics
    bounds = validate_sampling_bounds(
        float(overhead), float(observer_wall_ms), root_cov, producer_cov
    )
    diagnostics["sampling_overhead_ratio"] = bounds["sampling_overhead_ratio"]
    diagnostics["failure_reasons"].extend(bounds["failure_reasons"])
    diagnostics["valid"] = not diagnostics["failure_reasons"] and bounds["valid"]
    return diagnostics


def collect_io_accounting(
    root: Path,
    producer: Path,
    *,
    require_positive_io: bool = False,
) -> tuple[dict[str, int] | None, dict[str, int] | None, dict[str, Any]]:
    """Read and reconcile trial-root and nested-producer cgroup scopes and I/O counters."""
    root_values, root_io = _read_scope_detailed(root, scope_name="trial_root")
    producer_values, producer_io = _read_scope_detailed(producer, "producer_", scope_name="nested_producer")

    io_failure_reasons: list[str] = []
    io_failure_reasons.extend(root_io.get("failure_reasons") or [])
    io_failure_reasons.extend(producer_io.get("failure_reasons") or [])

    if root_io.get("read_bytes") is not None and root_io.get("write_bytes") is not None and producer_io.get("read_bytes") is not None and producer_io.get("write_bytes") is not None:
        r_read = int(root_io["read_bytes"])
        r_write = int(root_io["write_bytes"])
        p_read = int(producer_io["read_bytes"])
        p_write = int(producer_io["write_bytes"])
        if p_read > r_read:
            io_failure_reasons.append(
                f"producer_io_read_exceeds_trial_root:{p_read}>{r_read}"
            )
        if p_write > r_write:
            io_failure_reasons.append(
                f"producer_io_write_exceeds_trial_root:{p_write}>{r_write}"
            )
        root_devices = root_io.get("devices") or {}
        producer_devices = producer_io.get("devices") or {}
        for dev_id, p_dev in sorted(producer_devices.items()):
            r_dev = root_devices.get(dev_id)
            if r_dev is None:
                io_failure_reasons.append(f"producer_io_device_missing_from_trial_root:{dev_id}")
                continue
            if int(p_dev["rbytes"]) > int(r_dev["rbytes"]):
                io_failure_reasons.append(
                    f"producer_device_io_read_exceeds_trial_root:{dev_id}:{p_dev['rbytes']}>{r_dev['rbytes']}"
                )
            if int(p_dev["wbytes"]) > int(r_dev["wbytes"]):
                io_failure_reasons.append(
                    f"producer_device_io_write_exceeds_trial_root:{dev_id}:{p_dev['wbytes']}>{r_dev['wbytes']}"
                )
        if require_positive_io:
            if r_read <= 0:
                io_failure_reasons.append("trial_root_io_read_not_positive")
            if r_write <= 0:
                io_failure_reasons.append("trial_root_io_write_not_positive")
            if p_read <= 0:
                io_failure_reasons.append("producer_io_read_not_positive")
            if p_write <= 0:
                io_failure_reasons.append("producer_io_write_not_positive")
            if not root_io.get("device_ids") or not producer_io.get("device_ids"):
                io_failure_reasons.append("io_device_identities_missing_for_positive_control")

    io_accounting: dict[str, Any] = {
        "require_positive_io": bool(require_positive_io),
        "reconciled": len(io_failure_reasons) == 0,
        "failure_reasons": list(io_failure_reasons),
        "trial_root": root_io,
        "nested_producer": producer_io,
    }
    return root_values, producer_values, io_accounting


def collect_hierarchical_accounting(
    root: Path,
    producer: Path,
    sampler_receipt: dict[str, Any],
    wall_ms: float,
    interval_ms: int = 25,
    *,
    require_positive_io: bool = False,
) -> dict[str, Any]:
    diagnostics = sampling_diagnostics(sampler_receipt, interval_ms)
    if not diagnostics["valid"]:
        detail = "; ".join(diagnostics["failure_reasons"]) or "sampling_metrics_invalid"
        raise SamplingAccountingError(detail, diagnostics)
    start = float(sampler_receipt["trial_start_monotonic_s"])
    end = float(sampler_receipt["trial_end_monotonic_s"])
    measured_wall_ms = (end - start) * 1000.0
    if not math.isfinite(wall_ms) or wall_ms <= 0 or not math.isclose(wall_ms, measured_wall_ms, rel_tol=0.01, abs_tol=2.0):
        diagnostics["failure_reasons"].append("sampler_wall_interval_does_not_reconcile")
        diagnostics["reported_wall_duration_ms"] = wall_ms
        diagnostics["valid"] = False
        raise SamplingAccountingError("sampler wall interval does not reconcile with the recorded measurement", diagnostics)

    root_values, producer_values, io_accounting = collect_io_accounting(
        root,
        producer,
        require_positive_io=require_positive_io,
    )
    io_failure_reasons = list(io_accounting.get("failure_reasons") or [])
    diagnostics["io_accounting"] = io_accounting
    if io_failure_reasons or root_values is None or producer_values is None:
        diagnostics["failure_reasons"].extend(io_failure_reasons)
        diagnostics["valid"] = False
        detail = "; ".join(io_failure_reasons) or "hierarchical_scope_accounting_failed"
        raise SamplingAccountingError(detail, diagnostics)

    root_values.update({
        "memory_residency_mib_s": diagnostics["root_memory_residency_mib_s"],
        "memory_sample_coverage_ratio": diagnostics["root_memory_sample_coverage_ratio"],
        "memory_sampling_overhead_ms": float(sampler_receipt["sampling_overhead_ms"]),
        "wall_duration_ms": float(wall_ms),
    })
    producer_values.update({
        "producer_memory_residency_mib_s": diagnostics["producer_memory_residency_mib_s"],
        "producer_pid_placement_verified": True,
        "producer_escaped_pids": len(sampler_receipt["escaped_pids"]),
    })
    return {
        "hierarchy_verified": True,
        "trial_root": root_values,
        "nested_producer": producer_values,
        "io_accounting": io_accounting,
        "sampling_diagnostics": diagnostics,
        "observer_provenance": diagnostics.get("observer_provenance"),
        "scope_disclosure": "Cgroup resource counters cover the trial-root/producer hierarchy from verified placement through the final sample. Observer overhead includes initial/final cgroup reads, containment checks, and active sampling bookkeeping; observer wall duration spans the same actual interval and is not padded. Runner clone, cgroup setup/placement, independent host verification, and cgroup removal remain outside the cgroup. Outer end-to-end wall is measured separately; full lifecycle resource economics are not qualified.",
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
