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
import re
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


class SerialFrames:
    """Bounded, line-framed guest serial reader; never accepts a partial DONE token."""
    def __init__(self):
        self.pending=bytearray()

    def feed(self,chunk):
        self.pending.extend(chunk)
        if len(self.pending)>1024*1024:
            raise RuntimeError("serial line buffer exceeded limit")

    def pop_line(self):
        end=self.pending.find(b"\n")
        if end<0:return None
        line=bytes(self.pending[:end]).rstrip(b"\r")
        del self.pending[:end+1]
        return line.decode("utf-8",errors="replace")

def parse_done(line,tag):
    m=re.fullmatch(r"DONE:"+re.escape(tag)+r":(-?\d+)",line)
    return int(m.group(1)) if m else None

def read_line(proc,frames,deadline):
    fd=proc.stdout.fileno()
    while time.monotonic()<deadline:
        line=frames.pop_line()
        if line is not None:return line
        rem=max(0.01,deadline-time.monotonic())
        r,_,_=select.select([fd],[],[],min(0.05,rem))
        if r:
            chunk=os.read(fd,4096)
            if not chunk:raise RuntimeError("guest serial closed")
            frames.feed(chunk)
    raise RuntimeError("guest serial line deadline exceeded")

def wait_ready(proc,frames,timeout=25):
    deadline=time.monotonic()+timeout
    while True:
        if read_line(proc,frames,deadline)=="EXPENSIVE_AGENT_FC_READY":
            return

GUEST_PATH="/usr/bin:/bin"
TOOLCHAIN_PREFLIGHT=(
    "test -x /bin/sh && test -r /repo.tar && test -d /workspace && "
    "test -x /usr/bin/gcc && test -x /usr/bin/ld && test -x /usr/bin/as && "
    "test \"$(command -v ld)\" = /usr/bin/ld && "
    "printf 'AGENT_PATH=%s\\n' \"$PATH\" && "
    "printf 'AGENT_LD=%s\\n' \"$(command -v ld)\" && "
    "/usr/bin/ld --version && "
    "test ! -e /workspace/.qualification-link-probe && "
    "printf '%s\\n' 'int main(void) { return 0; }' | "
    "/usr/bin/gcc -O2 -fno-use-linker-plugin -static-libgcc -x c - -o /workspace/.qualification-link-probe && "
    "/workspace/.qualification-link-probe && rm /workspace/.qualification-link-probe && "
    "printf '%s\\n' AGENT_TOOLCHAIN_LINK_OK"
)
INITIAL_TEST_COMMAND=(
    "cd /workspace/calc-repo && /usr/bin/gcc -O2 -fno-use-linker-plugin "
    "-static-libgcc src/calc.c tests/test_calc.c -o test_calc && "
    "{ ./test_calc; rc=$?; printf 'EXIT=%s\\n' \"$rc\"; test \"$rc\" -eq 1; }"
)

def command_frame(tag,cmd):
    return f"CMD:{tag}:export PATH={GUEST_PATH}; {cmd}\n".encode("utf-8")

def toolchain_preflight_valid(response):
    return response["exit_code"]==0 and all(line in response["output_lines"] for line in
        ("AGENT_PATH=/usr/bin:/bin","AGENT_LD=/usr/bin/ld","AGENT_TOOLCHAIN_LINK_OK"))

def run_fc_cmd(proc,frames,cmd,tag,timeout=30):
    data=command_frame(tag,cmd)
    for i in range(0,len(data),12):
        proc.stdin.write(data[i:i+12]);proc.stdin.flush();time.sleep(0.003)
    deadline=time.monotonic()+timeout
    lines=[];total=0
    while True:
        try:
            line=read_line(proc,frames,deadline)
        except RuntimeError as exc:
            return {"tag":tag,"exit_code":None,"output_lines":[],"transcript":lines,"incomplete_tail":frames.pending.decode("utf-8",errors="replace"),"error":str(exc)}
        total+=len(line)+1
        if total>1024*1024:raise RuntimeError("guest response exceeded limit")
        lines.append(line)
        code=parse_done(line,tag)
        if code is not None:
            # Guest UART can echo the command. Preserve the transcript; exclude
            # the tag-specific command echo from semantic output checks.
            output=[line for line in lines[:-1] if not line.startswith("CMD:"+tag+":")]
            return {"tag":tag,"exit_code":code,"output_lines":output,"transcript":lines}

def step_result(name,elapsed,response,expected):
    output=response["output_lines"]
    ok=response["exit_code"]==0 and all(line in output for line in expected)
    return {"step":name,"elapsed_ms":elapsed,"ok":ok,"exit_code":response["exit_code"],
            "output":"\n".join(output),"serial_transcript":response["transcript"],"serial_error":response.get("error"),"incomplete_serial_tail":response.get("incomplete_tail")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--firecracker-bin", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--initramfs", required=True)
    ap.add_argument("--disk", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--retain-work-disk", default=None, help="Optional host path to write and retain the final working ext4 disk for independent verification.")
    args = ap.parse_args()

    td = Path(tempfile.mkdtemp(prefix="fc_agent_"))
    p1=p2=None
    stderr1=stderr2=None
    preflight=None
    steps=[]
    try:
        if args.retain_work_disk:
            work_disk = Path(args.retain_work_disk)
            work_disk.parent.mkdir(parents=True, exist_ok=True)
        else:
            work_disk = td / "work.ext4"
        shutil.copyfile(args.disk, work_disk)
        sock1 = str(td / "fc1.sock")
        sock2 = str(td / "fc2.sock")
        snap_vmstate = str(td / "vmstate.snap")
        snap_mem = str(td / "mem.snap")

        t_total = time.monotonic()
        t_boot = time.monotonic()

        stderr1=(td/"fc1.stderr").open("w+b")
        p1 = subprocess.Popen(
            [args.firecracker_bin, "--api-sock", sock1],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr1,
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

        frames1=SerialFrames()
        wait_ready(p1,frames1)
        provision_to_ready_ms = (time.monotonic() - t_boot) * 1000.0
        t_preflight=time.monotonic()
        preflight=run_fc_cmd(p1,frames1,TOOLCHAIN_PREFLIGHT,"preflight")
        preflight_ms=(time.monotonic()-t_preflight)*1000.0
        preflight_ok=toolchain_preflight_valid(preflight)

        if not preflight_ok:
            raise RuntimeError("coding-agent fixture preflight failed")

        # Step 1: Extract repo
        t1 = time.monotonic()
        out1 = run_fc_cmd(p1, frames1, "rm -rf /workspace/calc-repo && tar -xf /repo.tar -C /workspace && ls -1 /workspace/calc-repo/src", "s1")
        extract_ms = (time.monotonic() - t1) * 1000.0
        steps.append(step_result("extract_repo",extract_ms,out1,["calc.c","calc.h","main.c"]))
        if not steps[-1]["ok"]:
            raise RuntimeError("coding-agent step failed: extract_repo")

        # Steps 2 & 3: Compile & initial failing test
        t2 = time.monotonic()
        out2 = run_fc_cmd(p1, frames1, INITIAL_TEST_COMMAND, "s2")
        compile_and_initial_test_ms = (time.monotonic() - t2) * 1000.0
        steps.append(step_result("compile_and_initial_test",compile_and_initial_test_ms,out2,["FAIL pow(3,4)=3","TESTS_FAIL:1","EXIT=1"]))
        if not steps[-1]["ok"]:
            raise RuntimeError("coding-agent step failed: compile_and_initial_test")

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
        out3 = run_fc_cmd(p1, frames1, edit_one_line, "s3")
        edit_recompile_and_verify_ms = (time.monotonic() - t3) * 1000.0
        steps.append(step_result("edit_recompile_verify",edit_recompile_and_verify_ms,out3,["TESTS_PASS:3/3"]))
        if not steps[-1]["ok"]:
            raise RuntimeError("coding-agent step failed: edit_recompile_verify")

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
        stderr2=(td/"fc2.stderr").open("w+b")
        p2 = subprocess.Popen(
            [args.firecracker_bin, "--api-sock", sock2],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr2,
        )
        wait_sock(sock2)
        st_load, body_load = fc_api(sock2, "PUT", "/snapshot/load", {
            "snapshot_path": snap_vmstate,
            "mem_backend": {"backend_type": "File", "backend_path": snap_mem},
            "resume_vm": True,
        })
        assert st_load in (200, 204), f"snapshot/load failed: {st_load} {body_load}"
        restore_ms = (time.monotonic() - t_restore) * 1000.0
        frames2=SerialFrames()

        # Step 9 & 10: Follow-up commands on restored Firecracker VM
        t_first = time.monotonic()
        out4 = run_fc_cmd(p2, frames2, "/workspace/calc-repo/calc 3 4", "s4")
        restore_to_first_cmd_ms = (time.monotonic() - t_first) * 1000.0
        steps.append(step_result("restored_first_cmd",restore_to_first_cmd_ms,out4,["CALC_OUT:81"]))
        if not steps[-1]["ok"]:
            raise RuntimeError("coding-agent step failed: restored_first_cmd")

        t_follow = time.monotonic()
        out5 = run_fc_cmd(p2, frames2, "cd /workspace/calc-repo && ./test_calc && echo AGENT_PERSIST_MARKER_OK > /workspace/final_state.txt && sync && cat /workspace/final_state.txt", "s5")
        followup_verify_ms = (time.monotonic() - t_follow) * 1000.0
        steps.append(step_result("followup_verify",followup_verify_ms,out5,["TESTS_PASS:3/3","AGENT_PERSIST_MARKER_OK"]))
        if not steps[-1]["ok"]:
            raise RuntimeError("coding-agent step failed: followup_verify")

        peak_rss_kib = max(peak_rss_kib, read_rss_kib(p2.pid))

        # Step 11: Destroy
        t_destroy = time.monotonic()
        p2.kill()
        p2.wait(timeout=5)
        destroy_ms = (time.monotonic() - t_destroy) * 1000.0
        total_wall_ms = (time.monotonic() - t_total) * 1000.0

        disk_check=subprocess.run(["debugfs","-R","cat /workspace/final_state.txt",str(work_disk)],capture_output=True,text=True,timeout=10)
        host_disk_persisted=disk_check.returncode==0 and disk_check.stdout.strip()=="AGENT_PERSIST_MARKER_OK"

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
            "fixture_preflight":preflight,
            "guest_path":GUEST_PATH,
            "fixture_preflight_ok":preflight_ok,
            "fixture_preflight_excluded_from_boot_latency":True,
            "fixture_preflight_ms":preflight_ms,
            "total_wall_includes_fixture_preflight":True,
            "host_disk_verification":{
                "exit_code":disk_check.returncode,
                "stdout":disk_check.stdout,
                "stderr":disk_check.stderr,
                "checked_fs_path":"/workspace/final_state.txt",
                "retained_work_disk_path":str(work_disk) if args.retain_work_disk else None,
            },
            "steps": steps,
        }
        Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0
    except Exception as exc:
        # Retain actual transcripts on structured failures so the outer
        # comparator can reject the incomplete report without losing evidence.
        report={"runtime":"firecracker-v1.18.0","memory_mib":256,"vcpus":1,
                "host_disk_persisted":False,"steps":steps,"fixture_preflight":preflight,"guest_path":GUEST_PATH,
                "status":"FAIL","error":str(exc)}
        for label,stream in (("before_snapshot",stderr1),("after_restore",stderr2)):
            if stream is not None:
                stream.flush();stream.seek(0,os.SEEK_END);stream.seek(max(0,stream.tell()-16000))
                report[label+"_stderr_tail"]=stream.read().decode("utf-8",errors="replace")
        Path(args.output).write_text(json.dumps(report,indent=2),encoding="utf-8")
        print(json.dumps(report,indent=2))
        return 0 # The parent validates every step; incomplete report fails.
    finally:
        for proc in (p1,p2):
            if proc is not None and proc.poll() is None:
                proc.kill();proc.wait(timeout=5)
        for stream in (stderr1,stderr2):
            if stream is not None:stream.close()
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
