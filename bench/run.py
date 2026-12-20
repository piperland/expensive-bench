#!/usr/bin/env python3
"""Bounded external guest-readiness benchmark, with raw observations."""
import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import pathlib
import random
import re
import selectors
import signal
import statistics
import subprocess
import time

BASE = "console=ttyS0 reboot=k panic=1 quiet rdinit=/init"
PROFILES = {
    "baseline": BASE,
    "pci_off": BASE + " pci=off",
    "nomodules": BASE + " nomodules",
    "trust_cpu": BASE + " random.trust_cpu=on",
    "optimized": BASE + " pci=off nomodules random.trust_cpu=on",
}
EXPECTED_PRIMES = 1229
EXPECTED_CHECKSUM = b'e71f1f2b0d47a648'
EXPECTED_PROTOCOL = ['init', 'guest_ready', 'ready', 'guest_result', 'result', 'shutdown', 'done']
MAX_CAPTURE = 1024 * 1024

def digest(path):
    with pathlib.Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def memstats(pid):
    out = {}
    for filename, fields in (("status", {"VmRSS": "rss_kib", "VmHWM": "hwm_kib"}),
                             ("smaps_rollup", {"Pss": "pss_kib", "Rss": "smaps_rss_kib"})):
        try:
            with open(f"/proc/{pid}/{filename}") as f:
                for line in f:
                    name, _, data = line.partition(":")
                    if name in fields:
                        out[fields[name]] = int(data.split()[0])
        except (OSError, ValueError, IndexError):
            pass
    return out

def command(target, args, profile, folder):
    if target == "native":
        return [str(args.native)]
    cmdline = getattr(args, "cmdline", None) or PROFILES[profile]
    if target == "expensive":
        return [str(args.expensive), "run", "--kernel", str(args.kernel),
                "--initramfs", str(args.initramfs), "--cmdline", cmdline,
                "--memory-mib", str(args.memory), "--vcpus", "1",
                "--timeout-ms", "10000", "--echo-console", "--expect-qualification"]
    config = folder / "firecracker.json"
    config.write_text(json.dumps({
        "boot-source": {"kernel_image_path": str(args.kernel),
                        "initrd_path": str(args.initramfs), "boot_args": cmdline},
        "drives": [],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": args.memory, "smt": False}
    }, indent=2))
    return [str(args.firecracker), "--no-api", "--config-file", str(config)]

def reap_until(p, deadline):
    while True:
        pid, status, usage = os.wait4(p.pid, os.WNOHANG)
        if pid:
            p.returncode = os.waitstatus_to_exitcode(status)
            return usage
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.001)

def run_one(target, args, profile, folder):
    folder.mkdir(parents=True, exist_ok=False)
    cmd = command(target, args, profile, folder)
    observation = {"target": target, "profile": profile, "command": cmd,
                   "marker_order": [], "guest_protocol": [], "peak_sampled_memory_kib": {}, "memory_samples": 0,
                   "status": "FAIL"}
    usage = None
    captured = bytearray()
    pending = bytearray()
    stamps = {}
    work_ns = None
    deadline = time.monotonic() + args.timeout
    start = time.perf_counter_ns()
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True, bufsize=0,
                             env=getattr(args, "env", None))
    except OSError as ex:
        observation["error"] = str(ex)
        return observation
    try:
        assert p.stdout is not None
        os.set_blocking(p.stdout.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout, selectors.EVENT_READ)
            next_sample = time.monotonic()
            eof = False
            while not eof:
                now = time.monotonic()
                if now >= deadline:
                    observation["error"] = "deadline exceeded"
                    break
                if now >= next_sample:
                    values = memstats(p.pid)
                    if values:
                        observation["memory_samples"] += 1
                        for key, value in values.items():
                            peaks = observation["peak_sampled_memory_kib"]
                            peaks[key] = max(peaks.get(key, 0), value)
                    next_sample = now + 0.010
                for _, _ in selector.select(min(0.010, max(0, deadline - now))):
                    try:
                        data = os.read(p.stdout.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not data:
                        eof = True
                        break
                    when = time.perf_counter_ns()
                    if len(captured) + len(data) > MAX_CAPTURE:
                        observation["error"] = "output exceeded capture limit"
                        eof = True
                        break
                    captured.extend(data)
                    pending.extend(data)
                    while b"\n" in pending:
                        line, _, rest = pending.partition(b"\n")
                        pending = bytearray(rest)
                        line = line.rstrip(b"\r")
                        kind = None
                        protocol = None
                        if line == b"EXPENSIVE_USERSPACE_INIT":
                            protocol = "init"
                        elif line == b"EXPENSIVE_READY":
                            protocol = "guest_ready"
                        elif line.startswith(b"EXPENSIVE_RESULT:"):
                            protocol = "guest_result"
                            if line != b"EXPENSIVE_RESULT:primes=1229,checksum=0x" + EXPECTED_CHECKSUM:
                                observation["error"] = "incorrect guest qualification result"
                        elif line == b"EXPENSIVE_SHUTDOWN":
                            protocol = "shutdown"
                        elif line == b"BENCH_READY":
                            kind = protocol = "ready"
                        elif line == b"BENCH_DONE":
                            kind = protocol = "done"
                        elif match := re.fullmatch(rb"BENCH_RESULT primes=(\d+) checksum=0x([0-9a-f]{16}) work_ns=(\d+)", line):
                            kind = protocol = "result"
                            if int(match[1]) != EXPECTED_PRIMES or match[2] != EXPECTED_CHECKSUM or int(match[3]) <= 0:
                                observation["error"] = "incorrect benchmark workload result"
                            work_ns = int(match[3])
                        if protocol:
                            observation["guest_protocol"].append(protocol)
                        if kind:
                            observation["marker_order"].append(kind)
                            stamps.setdefault(kind, (when - start) / 1e6)
        if "error" not in observation or eof:
            usage = reap_until(p, deadline)
        if usage is None:
            observation.setdefault("error", "process did not exit before deadline")
    finally:
        if p.returncode is None:
            # Signal before reaping; the child PID cannot have been recycled.
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
        if p.stdout:
            p.stdout.close()
    finished = time.perf_counter_ns()
    observation["exit_code"] = p.returncode
    observation["full_lifecycle_ms"] = (finished - start) / 1e6
    observation["ready_ms"] = stamps.get("ready")
    observation["result_ms"] = stamps.get("result")
    observation["done_ms"] = stamps.get("done")
    observation["guest_work_ns"] = work_ns
    if usage is not None:
        observation["cpu_user_ms"] = usage.ru_utime * 1000
        observation["cpu_system_ms"] = usage.ru_stime * 1000
        observation["cpu_total_ms"] = (usage.ru_utime + usage.ru_stime) * 1000
        # Linux wait4 reports the process high-water RSS in KiB.
        observation["wait4_maxrss_kib"] = usage.ru_maxrss
    (folder / "console.log").write_bytes(captured)
    if (p.returncode == 0 and "error" not in observation and
        observation["marker_order"] == ["ready", "result", "done"] and
        observation["guest_protocol"] == EXPECTED_PROTOCOL and
        work_ns is not None):
        observation["status"] = "PASS"
    else:
        observation.setdefault("error", "invalid exit status or missing/duplicated/out-of-order markers")
    return observation

def summarize(samples):
    ok = [x for x in samples if x["status"] == "PASS"]
    summary = {"passed": len(ok), "total": len(samples), "failed": len(samples)-len(ok)}
    for field in ("ready_ms", "result_ms", "full_lifecycle_ms", "guest_work_ns",
                  "cpu_user_ms", "cpu_system_ms", "cpu_total_ms", "wait4_maxrss_kib"):
        vals = sorted(x[field] for x in ok if x.get(field) is not None)
        if vals:
            summary[field] = {"n": len(vals), "median": statistics.median(vals),
                              "p95_nearest_rank": vals[math.ceil(len(vals)*0.95)-1],
                              "min": vals[0], "max": vals[-1]}
    for field in ("rss_kib", "smaps_rss_kib", "pss_kib", "hwm_kib"):
        vals = [x["peak_sampled_memory_kib"][field] for x in ok if field in x["peak_sampled_memory_kib"]]
        if vals:
            summary["peak_sampled_" + field] = {"n": len(vals), "median": statistics.median(vals), "max": max(vals)}
    return summary

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=pathlib.Path)
    p.add_argument("--initramfs", type=pathlib.Path)
    p.add_argument("--firecracker", type=pathlib.Path)
    p.add_argument("--expensive", type=pathlib.Path)
    p.add_argument("--expensive-sha")
    p.add_argument("--native", type=pathlib.Path)
    p.add_argument("--out", required=True, type=pathlib.Path)
    p.add_argument("--iterations", type=int, default=3)
    p.add_argument("--density-batches", type=int, default=2)
    p.add_argument("--memory", type=int, default=128)
    p.add_argument("--timeout", type=int, default=15)
    p.add_argument("--smoke", action="store_true")
    a = p.parse_args()
    if not 1 <= a.iterations <= 20 or not 0 <= a.density_batches <= 3 or not 5 <= a.timeout <= 30 or not 128 <= a.memory <= 512:
        p.error("requested parameters exceed bounded benchmark limits")
    for name in ("kernel", "initramfs", "firecracker", "expensive", "native"):
        val = getattr(a, name)
        if val:
            val = val.resolve(strict=True)
            setattr(a, name, val)
    if a.expensive and (not a.expensive_sha or digest(a.expensive) != a.expensive_sha.lower()):
        p.error("an explicitly supplied Expensive binary requires its exact SHA-256")
    targets = [t for t in ("firecracker", "expensive") if getattr(a, t)]
    if targets and (not a.kernel or not a.initramfs):
        p.error("VM targets need kernel and initramfs")
    if not targets and not a.native:
        p.error("no targets")
    if a.native:
        targets.append("native")
    a.out = a.out.resolve()
    a.out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(137)
    profiles = ["optimized"] if a.smoke or targets == ["native"] else list(PROFILES)
    result = {"schema_version": 2, "workload_id": "sieve10000-xorshift64star1000000-v1", "seed": 137, "memory_mib": a.memory, "vcpus": 1,
              "host_uname": list(os.uname()), "memory_sample_scope": "launch_pid_only; missing PSS not zero", "profiles": {p: PROFILES[p] for p in profiles},
              "inputs": {n: {"path": str(getattr(a, n)), "sha256": digest(getattr(a, n))}
                         for n in ("kernel", "initramfs", "firecracker", "expensive", "native") if getattr(a, n)},
              "warmups": [], "samples": [], "density_batches": [], "summary": {}}
    def one(t, profile, name):
        return run_one(t, a, profile, a.out / name)
    for profile in profiles:
        order = targets[:]
        rng.shuffle(order)
        for t in order:
            result["warmups"].append(one(t, profile, f"warmup-{profile}-{t}"))
        for i in range(a.iterations):
            order = targets[:]
            rng.shuffle(order)
            for t in order:
                result["samples"].append(one(t, profile, f"{profile}-{i:02d}-{t}"))
    if not a.smoke and targets != ["native"]:
        vm_targets = [t for t in targets if t != "native"]
        for level in (1, 2, 4, 8):
            for batch in range(a.density_batches):
                order = vm_targets[:]
                rng.shuffle(order)
                for t in order:
                    started = time.perf_counter_ns()
                    with concurrent.futures.ThreadPoolExecutor(max_workers=level) as pool:
                        jobs = [pool.submit(one, t, "optimized", f"density-{level}-{batch}-{t}-{i}") for i in range(level)]
                        samples = [job.result() for job in jobs]
                    result["density_batches"].append({"target": t, "concurrency": level,
                        "batch": batch, "wall_ms": (time.perf_counter_ns()-started)/1e6,
                        "summary": summarize(samples), "samples": samples})
    for profile in profiles:
        for t in targets:
            result["summary"][f"{profile}/{t}"] = summarize([x for x in result["samples"] if x["target"] == t and x["profile"] == profile])
    all_samples = result["warmups"] + result["samples"] + [x for b in result["density_batches"] for x in b["samples"]]
    passed = sum(x["status"] == "PASS" for x in all_samples)
    result["qualification"] = {"passed": passed, "total": len(all_samples), "failed": len(all_samples)-passed}
    (a.out / "results.json").write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps({"summary": result["summary"], "qualification": result["qualification"]}, indent=2))
    return 0 if passed == len(all_samples) else 1

if __name__ == "__main__":
    raise SystemExit(main())

