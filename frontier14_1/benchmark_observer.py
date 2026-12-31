#!/usr/bin/env python3
"""
Reproducible Frontier XIV.1 v3.1 Observer Calibration Benchmark.

Explicitly separates:
  1. actual_linux_procfs_cgroup2fs: Live Linux /proc + real cgroup v2 memory.current
     measurements (subject to host container PID count and cgroup permissions).
  2. synthetic_320pid_hosted_density: Synthetic 320-PID proc-like tree paired with real
     cgroup_preflight._command() fixed-work SHA-256 subprocesses to model hosted Ubuntu
     24.04 runner PID density. Synthetic observations never substitute for hosted KVM runs.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import types
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "frontier14_1"))

import cgroup_preflight  # noqa: E402
import runtime  # noqa: E402

BASELINE_REF = "06eaa873615d72ae26ea10aacafab20cc27e2c55"


def _load_baseline_module(repo_root: Path) -> types.ModuleType:
    src = subprocess.check_output(
        ["git", "-C", str(repo_root), "show", f"{BASELINE_REF}:frontier14_1/runtime.py"],
        text=True,
    )
    mod = types.ModuleType("baseline_runtime_06eaa87")
    exec(compile(src, "baseline_runtime_06eaa87.py", "exec"), mod.__dict__)
    return mod


def _summarize_receipt(
    environment: str,
    mode: str,
    cohort: dict[str, Any],
    receipt: dict[str, Any],
) -> dict[str, Any]:
    diag = receipt["sampling_diagnostics"]
    return {
        "environment": environment,
        "mode": mode,
        "cohort": cohort["name"],
        "work_units": cohort["work_units"],
        "performance_gate": cohort["performance_gate"],
        "sample_count": diag["sample_count"],
        "observer_wall_duration_ms": round(diag["observer_wall_duration_ms"], 3),
        "sampling_overhead_ms": round(diag["sampling_overhead_ms"], 3),
        "sampling_overhead_pct": round((diag["sampling_overhead_ratio"] or 0.0) * 100.0, 4),
        "overhead_components_ms": {k: round(v, 3) for k, v in diag["overhead_components_ms"].items()},
        "root_coverage_ratio": round(diag["root_memory_sample_coverage_ratio"], 4),
        "producer_coverage_ratio": round(diag["producer_memory_sample_coverage_ratio"], 4),
        "observer_backend": receipt.get("observer_backend", "baseline_06eaa87_pathlib"),
        "observer_provenance": receipt.get("observer_provenance"),
        "observer_stats": receipt.get("observer_stats"),
        "valid": diag["valid"],
        "failure_reasons": diag["failure_reasons"],
    }


def run_actual_linux_cohort(
    mod: Any,
    cohort: dict[str, Any],
    label: str,
    **sampler_kwargs: Any,
) -> dict[str, Any]:
    self_cg = runtime._proc_cgroup_path(os.getpid())
    assert self_cg is not None
    cg_dir = Path("/sys/fs/cgroup") / self_cg.lstrip("/")
    cmd = cgroup_preflight._command(cohort["work_units"])
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    sampler = mod.HierarchySampler(cg_dir, cg_dir, interval_ms=25, **sampler_kwargs)
    sampler.set_process_group(proc.pid)
    sampler.start()
    _, stderr = proc.communicate(timeout=30)
    receipt = sampler.stop()
    if proc.returncode != 0:
        raise RuntimeError(f"cohort child failed ({proc.returncode}): {stderr}")
    return _summarize_receipt("actual_linux_procfs_cgroup2fs", label, cohort, receipt)


def run_synthetic_320pid_cohort(
    mod: Any,
    cohort: dict[str, Any],
    label: str,
    *,
    is_baseline: bool = False,
    **sampler_kwargs: Any,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        root = base / "trial"
        producer = root / "producer"
        producer.mkdir(parents=True)
        for p in (root, producer):
            (p / "memory.current").write_text("16777216\n", encoding="ascii")
        proc_dir = base / "proc"
        proc_dir.mkdir()
        for pid in range(1, 320):
            d = proc_dir / str(pid)
            d.mkdir()
            ppid = 2 if pid > 10 and pid % 2 == 0 else 1
            sid = 0 if ppid == 2 else pid
            comm = f"(kworker/{pid}:0-events)" if ppid == 2 else f"(svc-{pid})"
            (d / "stat").write_text(f"{pid} {comm} S {ppid} {sid} {sid} 0 -1 0\n", encoding="ascii")
            (d / "cgroup").write_text("0::/system.slice/unrelated.service\n", encoding="ascii")

        cmd = cgroup_preflight._command(cohort["work_units"])
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        cd = proc_dir / str(proc.pid)
        cd.mkdir(exist_ok=True)
        (cd / "stat").write_text(f"{proc.pid} (python3) R {os.getpid()} {proc.pid} {proc.pid} 0 -1 0\n", encoding="ascii")
        (cd / "cgroup").write_text("0::/trial/producer\n", encoding="ascii")

        if is_baseline:
            def base_proc_processes():
                processes = {}
                for entry in proc_dir.iterdir():
                    if not entry.name.isdecimal():
                        continue
                    pid = int(entry.name)
                    try:
                        stat = (entry / "stat").read_text(encoding="ascii")
                    except (FileNotFoundError, ProcessLookupError):
                        continue
                    closing = stat.rfind(")")
                    fields = stat[closing + 2 :].split() if closing >= 0 else []
                    processes[pid] = (int(fields[1]), int(fields[2]), fields[0])
                return processes

            def base_proc_cgroup_path(pid):
                text = (proc_dir / str(pid) / "cgroup").read_text(encoding="ascii")
                for line in text.splitlines():
                    if line.startswith("0::"):
                        return line[3:]
                raise ValueError(f"PID {pid} has no unified cgroup membership")

            with patch.object(mod, "CGROUP_ROOT", base), \
                 patch.object(mod, "_proc_processes", side_effect=base_proc_processes), \
                 patch.object(mod, "_proc_cgroup_path", side_effect=base_proc_cgroup_path):
                sampler = mod.HierarchySampler(root, producer, interval_ms=25)
                sampler.set_process_group(proc.pid)
                sampler.start()
                _, stderr = proc.communicate(timeout=30)
                receipt = sampler.stop()
        else:
            with patch.object(mod, "CGROUP_ROOT", base):
                sampler = mod.HierarchySampler(root, producer, interval_ms=25, proc_root=proc_dir, **sampler_kwargs)
                sampler.set_process_group(proc.pid)
                sampler.start()
                _, stderr = proc.communicate(timeout=30)
                receipt = sampler.stop()
        if proc.returncode != 0:
            raise RuntimeError(f"cohort child failed ({proc.returncode}): {stderr}")
        return _summarize_receipt("synthetic_320pid_hosted_density", label, cohort, receipt)


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproducible Frontier XIV.1 v3.1 observer calibration benchmark")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    baseline_mod = _load_baseline_module(REPO_ROOT)
    prov = runtime.native_observer_provenance()

    payload: dict[str, Any] = {
        "schema_version": 2,
        "baseline_commit": BASELINE_REF,
        "host_kernel": os.uname().release,
        "actual_linux_proc_pid_count": sum(1 for e in os.scandir("/proc") if e.name.isdecimal()),
        "observer_provenance": prov,
        "non_substitutable_disclosure": (
            "actual_linux_procfs_cgroup2fs measurements run against live kernel /proc and cgroup2fs "
            "memory.current in the local container without delegated cgroup mkdir; "
            "synthetic_320pid_hosted_density models Ubuntu 24.04 PID density on tmpfs and does not "
            "substitute for hosted KVM/cgroup-v2 hardware calibration."
        ),
        "actual_linux_procfs_cgroup2fs": [],
        "synthetic_320pid_hosted_density": [],
    }

    for cohort in cgroup_preflight.COHORTS:
        payload["actual_linux_procfs_cgroup2fs"].append(
            run_actual_linux_cohort(baseline_mod, cohort, "baseline_06eaa87")
        )
        payload["actual_linux_procfs_cgroup2fs"].append(
            run_actual_linux_cohort(runtime, cohort, "opt_python_scandir", use_native=False)
        )
        payload["actual_linux_procfs_cgroup2fs"].append(
            run_actual_linux_cohort(runtime, cohort, "opt_native_c_full", use_native=True, session_cache_mode=0)
        )
        payload["actual_linux_procfs_cgroup2fs"].append(
            run_actual_linux_cohort(runtime, cohort, "opt_native_c_cached", use_native=True, session_cache_mode=1)
        )

        payload["synthetic_320pid_hosted_density"].append(
            run_synthetic_320pid_cohort(baseline_mod, cohort, "baseline_06eaa87", is_baseline=True)
        )
        payload["synthetic_320pid_hosted_density"].append(
            run_synthetic_320pid_cohort(runtime, cohort, "opt_python_scandir", use_native=False)
        )
        payload["synthetic_320pid_hosted_density"].append(
            run_synthetic_320pid_cohort(runtime, cohort, "opt_native_c_full", use_native=True, session_cache_mode=0)
        )
        payload["synthetic_320pid_hosted_density"].append(
            run_synthetic_320pid_cohort(runtime, cohort, "opt_native_c_cached", use_native=True, session_cache_mode=2)
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    for section in ("actual_linux_procfs_cgroup2fs", "synthetic_320pid_hosted_density"):
        print(f"=== {section} ===")
        for r in payload[section]:
            c = r["overhead_components_ms"]
            print(
                f"{r['cohort']:18s} | {r['mode']:20s} | wall={r['observer_wall_duration_ms']:7.2f}ms | "
                f"ovh={r['sampling_overhead_ms']:6.3f}ms ({r['sampling_overhead_pct']:6.3f}%) | "
                f"cg={c['cgroup_reads']:5.3f}ms proc={c['process_containment_checks']:6.3f}ms | "
                f"n={r['sample_count']:2d} cov={r['root_coverage_ratio']*100:.1f}% valid={r['valid']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
