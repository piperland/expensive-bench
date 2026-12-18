#!/usr/bin/env python3
"""Fetch only documented public Firecracker artifacts. Record exact provenance."""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import tarfile
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

S3 = "https://s3.amazonaws.com/spec.ccfc.min"
RELEASES = "https://github.com/firecracker-microvm/firecracker/releases/download"
NS = {"s": "http://s3.amazonaws.com/doc/2006-03-01/"}

def checksum(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def get_xml(**params):
    url = S3 + "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(url, timeout=30) as r:
        return ET.fromstring(r.read(4 * 1024 * 1024))

def download(url, dest, cap):
    # Bound external artifacts even when Content-Length is unavailable.
    with urllib.request.urlopen(url, timeout=60) as r, dest.open("wb") as f:
        written = 0
        while chunk := r.read(1024 * 1024):
            written += len(chunk)
            if written > cap:
                raise ValueError("download exceeds size limit")
            f.write(chunk)

def get_kernel_key():
    tree = get_xml(**{"list-type":"2", "prefix":"firecracker-ci/", "delimiter":"/"})
    prefixes = [e.text for e in tree.findall("s:CommonPrefixes/s:Prefix", NS)]
    prefixes = sorted(x for x in prefixes if x and re.fullmatch(r"firecracker-ci/\d{8}-[^/]+/", x))
    if not prefixes:
        raise ValueError("no official CI artifact prefixes")
    for prefix in reversed(prefixes[-8:]):
        tree = get_xml(**{"list-type":"2", "prefix":prefix + "x86_64/vmlinux-6.1."})
        keys = [e.text for e in tree.findall("s:Contents/s:Key", NS)]
        matches = [k for k in keys if k and re.fullmatch(r"firecracker-ci/\d{8}-[^/]+/x86_64/vmlinux-6\.1\.\d+", k)]
        if matches:
            return max(matches, key=lambda k: int(k.rsplit(".", 1)[-1]))
    raise ValueError("no official x86-64 Linux 6.1 kernel in recent CI artifacts")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True, type=pathlib.Path)
    p.add_argument("--version", default="v1.18.0")
    p.add_argument("--kernel-key")
    p.add_argument("--kernel-sha")
    p.add_argument("--firecracker-sha")
    a = p.parse_args()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", a.version):
        p.error("expected a concrete release version")
    if bool(a.kernel_key) != bool(a.kernel_sha):
        p.error("kernel key and SHA-256 must be provided together")
    a.out.mkdir(parents=True, exist_ok=True)
    key = a.kernel_key or get_kernel_key()
    if not re.fullmatch(r"firecracker-ci/\d{8}-[^/]+/x86_64/vmlinux-6\.1\.\d+", key):
        p.error("kernel key is not an official versioned x86-64 CI artifact")
    kernel_url = S3 + "/" + key
    kernel = a.out / "vmlinux"
    download(kernel_url, kernel, 128 * 1024 * 1024)
    kernel_sha = checksum(kernel)
    if a.kernel_sha and a.kernel_sha.lower() != kernel_sha:
        raise ValueError("kernel SHA-256 mismatch")
    archive_url = f"{RELEASES}/{a.version}/firecracker-{a.version}-x86_64.tgz"
    archive = a.out / "firecracker.tgz"
    download(archive_url, archive, 64 * 1024 * 1024)
    archive_sha = checksum(archive)
    if a.firecracker_sha and a.firecracker_sha.lower() != archive_sha:
        raise ValueError("Firecracker release archive SHA-256 mismatch")
    fc = a.out / "firecracker"
    with tarfile.open(archive, "r:gz") as tar:
        mem = tar.getmember(f"release-{a.version}-x86_64/firecracker-{a.version}-x86_64")
        if not mem.isfile() or mem.size > 64 * 1024 * 1024:
            raise ValueError("unexpected Firecracker executable")
        with tar.extractfile(mem) as src, fc.open("wb") as dst:
            dst.write(src.read())
    fc.chmod(0o755)
    version = subprocess.check_output([str(fc.resolve()), "--version"], text=True, timeout=10).strip()
    if a.version.lstrip("v") not in version:
        raise ValueError("Firecracker version mismatch")
    provenance = {"firecracker_version": version, "firecracker_archive_url": archive_url,
                  "firecracker_archive_sha256": archive_sha, "firecracker_sha256": checksum(fc),
                  "kernel_key": key, "kernel_url": kernel_url, "kernel_sha256": kernel_sha,
                  "discovery_run": a.kernel_key is None or a.firecracker_sha is None}
    (a.out / "inputs.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(json.dumps(provenance, indent=2))

if __name__ == "__main__":
    main()
