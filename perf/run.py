#!/usr/bin/env python3
"""Independent bounded execution of approved Expensive performance assets."""
import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import resource
import selectors
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "bench"))
from qualify import digest, unpack

NAMES = ("sha256_bench", "memfd_ingest_bench", "snapshot_bench", "coding_agent_eval")
ENV_KEYS = {
    "sha256_bench": set(),
    "memfd_ingest_bench": set(),
    "snapshot_bench": {"EXPENSIVE_TEST_KERNEL", "EXPENSIVE_TEST_INITRAMFS", "EXPENSIVE_TEST_DISK"},
    "coding_agent_eval": {"EXPENSIVE_TEST_KERNEL", "EXPENSIVE_TEST_INITRAMFS", "EXPENSIVE_AGENT_DISK"},
}
MAX_LOG = 8 * 1024 * 1024
MAX_BINARY = 32 * 1024 * 1024
LIMIT_SECONDS = {"sha256_bench": 120, "memfd_ingest_bench": 120,
                 "snapshot_bench": 240, "coding_agent_eval": 240}
HEX64 = re.compile(r"[a-f0-9]{64}\Z")

def check_digest(path, sha):
    if not HEX64.fullmatch(sha) or digest(path) != sha:
        raise ValueError(f"SHA-256 mismatch: {path.name}")

def extract_performance(archive, dest, engine_commit, kernel_sha):
    dest.mkdir(exist_ok=False)
    expected = {"manifest.json", *NAMES}
    seen = set()
    with tarfile.open(archive, "r|gz") as tf:
        for entry in tf:
            name = entry.name
            cap = 128 * 1024 if name == "manifest.json" else MAX_BINARY
            if name not in expected or name in seen or not entry.isfile() or not 0 < entry.size <= cap:
                raise ValueError(f"invalid archive member {name!r}")
            with tf.extractfile(entry) as source, (dest / name).open("xb") as target:
                while chunk := source.read(1024 * 1024):
                    target.write(chunk)
            seen.add(name)
    if seen != expected:
        raise ValueError("performance archive contents mismatch")
    m = json.loads((dest / "manifest.json").read_text())
    if m.get("engine_commit") != engine_commit or m.get("pinned_vmlinux_sha256") != kernel_sha:
        raise ValueError("engine or kernel provenance mismatch")
    if not isinstance(m.get("files"), dict) or set(m["files"]) != set(NAMES):
        raise ValueError("performance manifest file set mismatch")
    contracts = m.get("execution_contracts")
    if not isinstance(contracts, dict) or set(contracts) != set(NAMES):
        raise ValueError("performance contract set mismatch")
    for name in NAMES:
        check_digest(dest / name, m["files"][name])
        with (dest / name).open("rb") as f:
            elf = f.read(20)
        if len(elf) != 20 or elf[:6] != b"\x7fELF\x02\x01" or elf[18:20] != b"\x3e\x00":
            raise ValueError(f"{name}: expected x86-64 ELF")
        c = contracts[name]
        if (not isinstance(c, dict) or c.get("command") != "./" + name or
            c.get("requires_kvm") is not bool(ENV_KEYS[name]) or
            not isinstance(c.get("env"), dict) or set(c["env"]) != ENV_KEYS[name]):
            raise ValueError(f"{name}: execution contract mismatch")
        (dest / name).chmod(0o755)
    return m

def cap_resources():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024**3, 2 * 1024**3))

def run_program(executable, env, work, out, timeout):
    stdout_path = out / (executable.name + ".stdout")
    stderr_path = out / (executable.name + ".stderr")
    started = time.monotonic()
    deadline = started + timeout
    error = None
    p = subprocess.Popen([str(executable)], cwd=work, env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, start_new_session=True,
                         preexec_fn=cap_resources)
    try:
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr, selectors.DefaultSelector() as sel:
            for pipe, dest in ((p.stdout, stdout), (p.stderr, stderr)):
                os.set_blocking(pipe.fileno(), False)
                sel.register(pipe, selectors.EVENT_READ, dest)
            total = 0
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    error = "timeout"
                    break
                for key, _ in sel.select(min(0.2, remaining)):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    if total > MAX_LOG:
                        error = "output limit exceeded"
                        break
                    key.data.write(chunk)
                if error:
                    break
            if not error:
                try:
                    p.wait(timeout=max(0.01, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    error = "timeout"
    finally:
        if p.returncode is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait(timeout=5)
        p.stdout.close()
        p.stderr.close()
    result = {"exit_code": p.returncode, "wall_ms": (time.monotonic()-started)*1000,
              "status": "FAIL", "stdout": stdout_path.name, "stderr": stderr_path.name}
    if error or p.returncode != 0:
        result["error"] = error or "nonzero exit"
        return result
    try:
        result["observations"] = validate_output(executable.name, stdout_path.read_text())
        result["status"] = "PASS"
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        result["error"] = f"output validation: {exc}"
    return result

def positive(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value > 0

def validate_storage(report, logical_key, allocated_key, expected_mib):
    logical, allocated = report[logical_key], report[allocated_key]
    if type(logical) is not int or logical != expected_mib * 1024**2:
        raise ValueError("snapshot logical bytes do not match configured memory")
    # st_blocks is allocation telemetry, not an authenticated identity field.
    # Filesystem metadata/rounding can make allocated bytes exceed logical bytes.
    if type(allocated) is not int or allocated < 0 or allocated % 512:
        raise ValueError("invalid snapshot allocated byte count")

def validate_output(name, output):
    if name == "sha256_bench":
        pattern = re.compile(r"\S+: bytes=(\d+) chunk=(\d+) elapsed_ms=(\d+(?:\.\d+)?) throughput_mib_s=(\d+(?:\.\d+)?) backend=(\S+) digest=([0-9a-f]{16})")
        expected = {(n*1024*1024, c) for n in (128,256,512,1024) for c in (65536,1048576)}
        rows = []
        prefixes = {}
        block = b"\x5a" * 1048576
        for line in output.splitlines():
            match = pattern.fullmatch(line)
            if not match:
                raise ValueError("unexpected SHA benchmark row")
            n, c = map(int, match.group(1,2))
            if (n,c) not in expected:
                raise ValueError("unexpected or duplicated SHA size")
            expected.remove((n,c))
            if n not in prefixes:
                h = hashlib.sha256()
                for _ in range(n//len(block)):
                    h.update(block)
                prefixes[n] = h.hexdigest()[:16]
            if match[6] != prefixes[n] or not all(positive(float(match[i])) for i in (3,4)):
                raise ValueError("SHA benchmark result mismatch")
            rows.append({"bytes":n,"chunk_bytes":c,"elapsed_ms":float(match[3]),"throughput_mib_s":float(match[4]),"backend":match[5],"digest_prefix":match[6]})
        if expected:
            raise ValueError("missing SHA benchmark rows")
        return rows
    if name == "memfd_ingest_bench":
        pattern = re.compile(r"\S+: bytes=(\d+) runs=(\d+) p50_ms=(\d+(?:\.\d+)?) throughput_mib_s=(\d+(?:\.\d+)?) samples=(\[.*\])")
        expected = {128*1024*1024,256*1024*1024}
        rows = []
        for line in output.splitlines():
            m = pattern.fullmatch(line)
            if not m:
                raise ValueError("unexpected memfd row")
            n,runs = int(m[1]),int(m[2]); samples=json.loads(m[5])
            if n not in expected or runs != 5 or len(samples) != runs or not all(positive(x) for x in samples):
                raise ValueError("memfd sample denominator mismatch")
            if not positive(float(m[3])) or not positive(float(m[4])) or abs(sorted(samples)[2]-float(m[3]))>0.02:
                raise ValueError("memfd timing inconsistency")
            expected.remove(n)
            rows.append({"bytes":n,"p50_ms":float(m[3]),"throughput_mib_s":float(m[4]),"samples_ms":samples})
        if expected:
            raise ValueError("missing memfd benchmark rows")
        return rows
    report = json.loads(output)
    if name == "snapshot_bench":
        for vcpu in (1,2):
            s = report[f"vcpu_{vcpu}"]
            if s["vcpus"] != vcpu or len(s["clones"]) != 4 or not all(
                c["http_ok"] is True and c["divergent_write_ok"] is True for c in s["clones"]):
                raise ValueError("snapshot clone correctness mismatch")
            if {c["clone_index"] for c in s["clones"]} != set(range(4)):
                raise ValueError("snapshot clone indices mismatch")
            if s["repeated_restore_attempts"] != 10 or s["repeated_restore_successes"] != 10 or s["fd_before"] != s["fd_after"]:
                raise ValueError("snapshot restore/reclamation mismatch")
            validate_storage(s, "memory_file_bytes", "memory_file_allocated_bytes", 128)
            if not all(positive(s[k]) for k in ("boot_to_ready_ms","snapshot_create_ms","manifest_bytes","memory_file_bytes")):
                raise ValueError("snapshot timing/size missing")
    elif name == "coding_agent_eval":
        expected = ["extract_repo","compile_and_initial_test","edit_recompile_verify","restored_first_cmd","followup_verify"]
        if (report["runtime"] != "expensive" or report["memory_mib"] != 256 or report["vcpus"] != 1 or
            report["host_disk_persisted"] is not True or report["fd_before"] != report["fd_after"] or
            [s["step"] for s in report["steps"]] != expected or not all(s["ok"] is True for s in report["steps"])):
            raise ValueError("coding-agent correctness/reclamation mismatch")
        validate_storage(report, "snapshot_memory_bytes", "snapshot_memory_allocated_bytes", 256)
        for k in ("provision_to_ready_ms","extract_ms","compile_and_initial_test_ms","edit_recompile_and_verify_ms",
                  "snapshot_create_ms","restore_ms","restore_to_first_cmd_ms","followup_verify_ms","destroy_ms","total_wall_ms"):
            if not positive(report[k]):
                raise ValueError(f"missing timing: {k}")
    else:
        raise ValueError("unknown benchmark")
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("performance","qualification","kernel","output"):
        parser.add_argument("--"+name,type=pathlib.Path,required=True)
    for name in ("performance-sha","qualification-sha","kernel-sha","engine-commit"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--agent-disk",type=pathlib.Path)
    parser.add_argument("--agent-disk-sha")
    a=parser.parse_args()
    a.output=a.output.resolve()
    a.output.mkdir(parents=True,exist_ok=False)
    for path,sha in ((a.performance,a.performance_sha),(a.qualification,a.qualification_sha),(a.kernel,a.kernel_sha)):
        check_digest(path,sha)
    if not re.fullmatch(r"[0-9a-f]{40}",a.engine_commit):
        raise ValueError("invalid engine commit")
    if bool(a.agent_disk) != bool(a.agent_disk_sha):
        raise ValueError("agent disk requires its exact approved SHA-256")
    if a.agent_disk:
        check_digest(a.agent_disk,a.agent_disk_sha)
        a.agent_disk=a.agent_disk.resolve()
    report={"engine_commit":a.engine_commit,"performance_sha256":a.performance_sha,
            "qualification_sha256":a.qualification_sha,"kernel_sha256":a.kernel_sha,
            "scope":"snapshot-and-coding-agent" if a.agent_disk else "snapshot-only",
            "benchmarks":{}}
    with tempfile.TemporaryDirectory(prefix="expensive-perf-") as td:
        root=pathlib.Path(td)
        p=root/"perf"; q=root/"qual"
        m=extract_performance(a.performance,p,a.engine_commit,a.kernel_sha)
        qm=unpack(a.qualification,q,a.kernel)
        if qm["engine_commit"] != a.engine_commit:
            raise ValueError("qualification manifest commit mismatch")
        if a.agent_disk and digest(q/"guest-disk.ext4")==a.agent_disk_sha:
            raise ValueError("ordinary qualification disk is not a coding-agent fixture")
        report["manifest"]=m
        report["qualification_manifest"]=qm
        report["agent_disk_sha256"]=a.agent_disk_sha
        for name in NAMES:
            if name == "coding_agent_eval" and not a.agent_disk:
                report["benchmarks"][name]={"status":"NOT_RUN","reason":"separately approved compiler-equipped guest disk unavailable"}
                continue
            work=root/(name+"-work")
            work.mkdir()
            env={"PATH":"/usr/bin:/bin","HOME":str(work),"TMPDIR":str(work),"LANG":"C","LC_ALL":"C"}
            if ENV_KEYS[name]:
                env.update(EXPENSIVE_TEST_KERNEL=str(q/"vmlinux"),
                           EXPENSIVE_TEST_INITRAMFS=str(q/"guest-initramfs.cpio.gz"))
                if name=="snapshot_bench":
                    env["EXPENSIVE_TEST_DISK"]=str(q/"guest-disk.ext4")
                else:
                    env["EXPENSIVE_AGENT_DISK"]=str(a.agent_disk)
            report["benchmarks"][name]=run_program(p/name,env,work,a.output,LIMIT_SECONDS[name])
    selected=[v for v in report["benchmarks"].values() if v["status"]!="NOT_RUN"]
    report["status"]="PASS_REQUESTED_SCOPE" if all(v["status"]=="PASS" for v in selected) else "FAIL"
    (a.output/"performance.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:v["status"] for k,v in report["benchmarks"].items()},indent=2))
    print(report["status"])
    return 0 if report["status"]=="PASS_REQUESTED_SCOPE" else 1

if __name__=="__main__":
    raise SystemExit(main())
