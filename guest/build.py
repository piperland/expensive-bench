#!/usr/bin/env python3
"""Build a deterministic, standalone, minimal initramfs (newc)."""
import argparse
import pathlib
import stat
import subprocess

def entry(name, ino, mode, data=b"", rmajor=0, rminor=0):
    name_bytes = name.encode() + b"\0"
    fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, rmajor, rminor,
              len(name_bytes), 0)
    header = b"070701" + b"".join(f"{x:08x}".encode() for x in fields)
    record = header + name_bytes
    record += b"\0" * (-len(record) % 4)
    record += data + b"\0" * (-len(data) % 4)
    return record

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=pathlib.Path, required=True)
    args = p.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    init = args.out / "init"
    source = pathlib.Path(__file__).with_name("init.c")
    subprocess.run(["cc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(source), "-o", str(init)], check=True)
    records = [entry("dev", 1, stat.S_IFDIR | 0o755),
               entry("dev/console", 2, stat.S_IFCHR | 0o600, rmajor=5, rminor=1),
               entry("dev/null", 3, stat.S_IFCHR | 0o666, rmajor=1, rminor=3),
               entry("init", 4, stat.S_IFREG | 0o755, init.read_bytes()),
               entry("TRAILER!!!", 5, 0)]
    data = b"".join(records)
    (args.out / "initramfs.cpio").write_bytes(data + b"\0" * (-len(data) % 512))

if __name__ == "__main__":
    main()
