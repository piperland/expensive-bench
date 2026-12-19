#!/usr/bin/env python3
"""Qualify explicitly released test executables, without engine source."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import resource
import selectors
import shutil
import time
import signal
import subprocess
import tarfile

LIMITS = {
    "manifest.json": 128 * 1024,
    "kvm_integration": 128 * 1024 * 1024,
    "adversarial": 128 * 1024 * 1024,
    "vertical_slice": 128 * 1024 * 1024,
    "vmlinux": 128 * 1024 * 1024,
    "guest-initramfs.cpio.gz": 256 * 1024 * 1024,
    "guest-disk.ext4": 1024 * 1024 * 1024,
}
COUNTS = {"kvm_integration": 12, "adversarial": 5, "vertical_slice": 6}

def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()

def unpack(archive, dest, external_kernel=None, embedded_kernel=False):
    if embedded_kernel and external_kernel is None:
        raise ValueError("embedded kernel mode requires pinned external kernel")
    required = set(LIMITS) - ({"vmlinux"} if external_kernel and not embedded_kernel else set())
    seen = set()
    dest.mkdir(parents=True, exist_ok=False)
    with tarfile.open(archive, "r|gz") as tar:
        for entry in tar:
            name = entry.name
            if (name not in required or name in seen or not entry.isfile() or
                entry.size <= 0 or entry.size > LIMITS[name]):
                raise ValueError(f"unexpected or oversized archive entry {name!r}")
            with tar.extractfile(entry) as src, (dest / name).open("xb") as out:
                while chunk := src.read(1024 * 1024):
                    out.write(chunk)
            seen.add(name)
    if seen != required:
        raise ValueError(f"missing entries: {required-seen}")
    if external_kernel:
        if not external_kernel.is_file() or not 0 < external_kernel.stat().st_size <= LIMITS["vmlinux"]:
            raise ValueError("invalid upstream kernel")
        if embedded_kernel and digest(dest / "vmlinux") != digest(external_kernel):
            raise ValueError("embedded kernel does not match upstream kernel")
        shutil.copyfile(external_kernel, dest / "vmlinux")
    manifest = json.loads((dest / "manifest.json").read_text())
    if not re.fullmatch(r"[0-9a-f]{40}", manifest.get("engine_commit", "")):
        raise ValueError("manifest lacks an exact engine commit")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != set(LIMITS)-{"manifest.json"}:
        raise ValueError("manifest file set mismatch")
    for name, sha in files.items():
        if not isinstance(sha, str) or digest(dest / name) != sha:
            raise ValueError(f"artifact checksum mismatch: {name}")
    for name in COUNTS:
        (dest / name).chmod(0o755)
    return manifest

def cap_output():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def run_suite(executable, count, env, log):
    # Bound captured console data, not guest snapshot/disk writes.
    deadline = time.monotonic() + 200
    max_log = 16 * 1024 * 1024
    timed_out = False
    overflow = False
    with log.open("wb") as out:
        p = subprocess.Popen([str(executable), "--ignored", "--test-threads=1", "--nocapture"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=env, start_new_session=True, preexec_fn=cap_output)
        captured = 0
        try:
            os.set_blocking(p.stdout.fileno(), False)
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout, selectors.EVENT_READ)
                eof = False
                while not eof:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    for _, _ in selector.select(min(remaining, 0.1)):
                        try:
                            chunk = os.read(p.stdout.fileno(), 65536)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            eof = True
                            break
                        if captured + len(chunk) > max_log:
                            overflow = True
                            eof = True
                            break
                        out.write(chunk)
                        captured += len(chunk)
            if not timed_out and not overflow:
                try:
                    p.wait(timeout=max(0.01, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    timed_out = True
        finally:
            if p.returncode is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait(timeout=5)
            p.stdout.close()
    text = log.read_text(errors="replace")
    matches = re.findall(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
    passed = p.returncode == 0 and not timed_out and not overflow and matches == [("ok", str(count), "0", "0")]
    return {"status": "PASS" if passed else "FAIL", "expected": count,
            "exit_code": p.returncode, "timed_out": timed_out, "log_overflow": overflow,
            "result_lines": matches}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=pathlib.Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--kernel", type=pathlib.Path, help="Pinned external upstream kernel")
    parser.add_argument("--embedded-kernel", action="store_true", help="Accept explicitly selected full archive; verify kernel against upstream")
    a = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", a.sha256) or digest(a.archive) != a.sha256.lower():
        parser.error("archive SHA-256 mismatch")
    a.out = a.out.resolve()
    a.out.mkdir(parents=True, exist_ok=False)
    assets = a.out.parent / "qualification-inputs"
    manifest = unpack(a.archive, assets, a.kernel, a.embedded_kernel)
    env = dict(os.environ)
    env.update(EXPENSIVE_TEST_KERNEL=str(assets / "vmlinux"),
               EXPENSIVE_TEST_INITRAMFS=str(assets / "guest-initramfs.cpio.gz"),
               EXPENSIVE_TEST_DISK=str(assets / "guest-disk.ext4"))
    result = {"engine_commit": manifest["engine_commit"], "archive_sha256": a.sha256.lower(),
              "archive_format": "full" if a.embedded_kernel else "kernel-free",
              "expected_total": sum(COUNTS.values()), "suites": {}}
    for name, count in COUNTS.items():
        result["suites"][name] = run_suite(assets / name, count, env, a.out / (name+".log"))
    result["status"] = "PASS" if all(s["status"] == "PASS" for s in result["suites"].values()) else "FAIL"
    (a.out / "qualification.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
