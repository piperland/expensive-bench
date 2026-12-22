#!/usr/bin/env python3
"""
Executes the Section 7 11-step Real Coding-Agent Workload on Firecracker v1.18.0
using the identical Linux kernel, guest fixture initramfs, and 192 MiB ext4
Virtio-Blk disk image (256 MiB RAM, 1 vCPU), including live Firecracker
pause -> snapshot/create -> snapshot/load -> resume -> follow-up verification.
"""

import argparse
import http.client
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.sock_path = sock_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.sock_path)


def fc_api(sock_path: str, method: str, path: str, body: dict) -> tuple[int, str]:
    conn = UnixHTTPConnection(sock_path, timeout=30.0)
    payload = json.dumps(body).encode("utf-8")
    conn.request(method, path, body=payload, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, data


def wait_sock(sock_path: str, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(sock_path):
            return
        time.sleep(0.01)
    raise RuntimeError(f"Firecracker API socket {sock_path} did not appear")


def read_rss_kib(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmHWM:") or line.startswith("VmRSS:"):
                    if line.startswith("VmHWM:"):
                        return int(line.split()[1])
    except OSError:
        pass
    return 0


def read_until(proc: subprocess.Popen, marker: str, timeout: float = 30.0) -> str:
    fd = proc.stdout.fileno()
    buf = bytearray()
    deadline = time.monotonic() + timeout
    marker_b = marker.encode("utf-8")
    while time.monotonic() < deadline:
        rem = max(0.01, deadline - time.monotonic())
        r, _, _ = select.select([fd], [], [], min(0.05, rem))
        if r:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf.extend(chunk)
            if marker_b in buf:
                return buf.decode("utf-8", errors="replace")
    raise RuntimeError(
        f"Timed out waiting for {marker!r}; got:\n{buf.decode('utf-8', errors='replace')[-1000:]}"
    )


def run_fc_cmd(proc: subprocess.Popen, cmd: str, tag: str, timeout: float = 30.0) -> str:
    data = f"CMD:{tag}:{cmd}\n".encode("utf-8")
    for i in range(0, len(data), 12):
        proc.stdin.write(data[i : i + 12])
        proc.stdin.flush()
        time.sleep(0.003)
    return read_until(proc, f"DONE:{tag}:", timeout=timeout)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--firecracker-bin", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--initramfs", required=True)
    ap.add_argument("--disk", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    td = Path(tempfile.mkdtemp(prefix="fc_agent_"))
    try:
        work_disk = td / "work.ext4"
        shutil.copyfile(args.disk, work_disk)
        sock1 = str(td / "fc1.sock")
        sock2 = str(td / "fc2.sock")
        snap_vmstate = str(td / "vmstate.snap")
        snap_mem = str(td / "mem.snap")

        t_total = time.monotonic()
        t_boot = time.monotonic()

        p1 = subprocess.Popen(
            [args.firecracker_bin, "--api-sock", sock1],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        wait_sock(sock1)

        cmdline = (
            "console=ttyS0,115200n8 quiet loglevel=0 reboot=k panic=1 "
            "pci=off nomodules random.trust_cpu=on expensive.mode=agent_fc"
        )
        assert fc_api(sock1, "PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": 256})[0] in (200, 204)
        assert fc_api(sock1, "PUT", "/boot-source", {
            "kernel_image_path": args.kernel,
            "initrd_path": args.initramfs,
            "boot_args": cmdline,
        })[0] in (200, 204)
        assert fc_api(sock1, "PUT", "/drives/rootfs", {
            "drive_id": "rootfs",
            "path_on_host": str(work_disk),
            "is_root_device": False,
            "is_read_only": False,
        })[0] in (200, 204)
        assert fc_api(sock1, "PUT", "/actions", {"action_type": "InstanceStart"})[0] in (200, 204)

        read_until(p1, "EXPENSIVE_AGENT_FC_READY", timeout=25.0)
        provision_to_ready_ms = (time.monotonic() - t_boot) * 1000.0
        steps = []

        # Step 1: Extract repo
        t1 = time.monotonic()
        out1 = run_fc_cmd(p1, "rm -rf /workspace/calc-repo && tar -xf /repo.tar -C /workspace && ls /workspace/calc-repo/src", "s1")
        extract_ms = (time.monotonic() - t1) * 1000.0
        steps.append({"step": "extract_repo", "elapsed_ms": extract_ms, "ok": "calc.c" in out1 and "DONE:s1:0" in out1})

        # Steps 2 & 3: Compile & initial failing test
        t2 = time.monotonic()
        out2 = run_fc_cmd(p1, "cd /workspace/calc-repo && /usr/bin/gcc -O2 -fno-use-linker-plugin -static-libgcc src/calc.c tests/test_calc.c -o test_calc && ./test_calc; echo EXIT=$?", "s2")
        compile_and_initial_test_ms = (time.monotonic() - t2) * 1000.0
        steps.append({"step": "compile_and_initial_test", "elapsed_ms": compile_and_initial_test_ms, "ok": "FAIL pow(3,4)=3" in out2})

        # Steps 4, 5 & 6: Edit, recompile, verify, sync
        t3 = time.monotonic()
        edit_one_line = (
            "cd /workspace/calc-repo && printf '%s\\n' "
            "'#include \"calc.h\"' "
            "'int64_t calc_add(int64_t a, int64_t b) { return a + b; }' "
            "'int64_t calc_mul(int64_t a, int64_t b) { return a * b; }' "
            "'int64_t calc_pow(int64_t base, uint32_t exp) { int64_t acc = 1; for (uint32_t i = 0; i < exp; i++) acc *= base; return acc; }' "
            "> src/calc.c && /usr/bin/gcc -O2 -fno-use-linker-plugin -static-libgcc src/calc.c tests/test_calc.c -o test_calc && /usr/bin/gcc -O2 -fno-use-linker-plugin -static-libgcc src/calc.c src/main.c -o calc && ./test_calc && sync"
        )
        out3 = run_fc_cmd(p1, edit_one_line, "s3")
        edit_recompile_and_verify_ms = (time.monotonic() - t3) * 1000.0
        steps.append({"step": "edit_recompile_verify", "elapsed_ms": edit_recompile_and_verify_ms, "ok": "TESTS_PASS:3/3" in out3})

        peak_rss_kib = read_rss_kib(p1.pid)

        # Step 7: Simulated model idle interval + Firecracker pause & snapshot
        t_idle = time.monotonic()
        time.sleep(0.250)
        simulated_model_idle_ms = (time.monotonic() - t_idle) * 1000.0

        t_snap = time.monotonic()
        st_pause, body_pause = fc_api(sock1, "PATCH", "/vm", {"state": "Paused"})
        assert st_pause in (200, 204), f"pause failed: {st_pause} {body_pause}"
        st_snap, body_snap = fc_api(sock1, "PUT", "/snapshot/create", {
            "snapshot_type": "Full",
            "snapshot_path": snap_vmstate,
            "mem_file_path": snap_mem,
        })
        assert st_snap in (200, 204), f"snapshot/create failed: {st_snap} {body_snap}"
        snapshot_create_ms = (time.monotonic() - t_snap) * 1000.0
        p1.kill()
        p1.wait(timeout=5)

        snapshot_manifest_bytes = os.path.getsize(snap_vmstate)
        snapshot_memory_bytes = os.path.getsize(snap_mem)

        # Step 8: Restore in fresh Firecracker process
        t_restore = time.monotonic()
        p2 = subprocess.Popen(
            [args.firecracker_bin, "--api-sock", sock2],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        wait_sock(sock2)
        st_load, body_load = fc_api(sock2, "PUT", "/snapshot/load", {
            "snapshot_path": snap_vmstate,
            "mem_backend": {"backend_type": "File", "backend_path": snap_mem},
            "resume_vm": True,
        })
        assert st_load in (200, 204), f"snapshot/load failed: {st_load} {body_load}"
        restore_ms = (time.monotonic() - t_restore) * 1000.0

        # Step 9 & 10: Follow-up commands on restored Firecracker VM
        t_first = time.monotonic()
        out4 = run_fc_cmd(p2, "/workspace/calc-repo/calc 3 4", "s4")
        restore_to_first_cmd_ms = (time.monotonic() - t_first) * 1000.0
        steps.append({"step": "restored_first_cmd", "elapsed_ms": restore_to_first_cmd_ms, "ok": "CALC_OUT:81" in out4})

        t_follow = time.monotonic()
        out5 = run_fc_cmd(p2, "cd /workspace/calc-repo && ./test_calc && echo AGENT_PERSIST_MARKER_OK > /workspace/final_state.txt && sync && cat /workspace/final_state.txt", "s5")
        followup_verify_ms = (time.monotonic() - t_follow) * 1000.0
        steps.append({"step": "followup_verify", "elapsed_ms": followup_verify_ms, "ok": "AGENT_PERSIST_MARKER_OK" in out5})

        peak_rss_kib = max(peak_rss_kib, read_rss_kib(p2.pid))

        # Step 11: Destroy
        t_destroy = time.monotonic()
        p2.kill()
        p2.wait(timeout=5)
        destroy_ms = (time.monotonic() - t_destroy) * 1000.0
        total_wall_ms = (time.monotonic() - t_total) * 1000.0

        host_disk_persisted = b"AGENT_PERSIST_MARKER_OK" in work_disk.read_bytes()

        report = {
            "runtime": "firecracker-v1.18.0",
            "memory_mib": 256,
            "vcpus": 1,
            "provision_to_ready_ms": provision_to_ready_ms,
            "extract_ms": extract_ms,
            "compile_and_initial_test_ms": compile_and_initial_test_ms,
            "edit_recompile_and_verify_ms": edit_recompile_and_verify_ms,
            "simulated_model_idle_ms": simulated_model_idle_ms,
            "snapshot_create_ms": snapshot_create_ms,
            "snapshot_manifest_bytes": snapshot_manifest_bytes,
            "snapshot_memory_bytes": snapshot_memory_bytes,
            "restore_ms": restore_ms,
            "restore_to_first_cmd_ms": restore_to_first_cmd_ms,
            "followup_verify_ms": followup_verify_ms,
            "destroy_ms": destroy_ms,
            "total_wall_ms": total_wall_ms,
            "peak_rss_kib": peak_rss_kib,
            "host_disk_persisted": host_disk_persisted,
            "steps": steps,
        }
        Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
