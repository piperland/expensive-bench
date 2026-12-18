# Binary handoff

The benchmark repository intentionally has no private engine source. Build and review distributable artifacts in an authorized environment; publication of any binary or test fixture must be deliberately approved. The public workflow never checks out a private project and requires no private repository credentials.

## Competitive runtime asset

- Name: `expensive-linux-x86_64`
- Format: executable Linux x86-64 ELF, compatible with Ubuntu 24.04
- Commands: `doctor --json` and `run --kernel PATH --initramfs PATH --cmdline ARGS --memory-mib N --vcpus 1 --timeout-ms 10000 --echo-console`
- Record exact source commit, build profile, toolchain, dependency lockfile digest and SHA-256 of the binary.
- Review for embedded secret data, private absolute paths, and accidental debug information before intentional public distribution.

An authorized maintainer publishes the approved asset on a versioned public release in this repository. Dispatch the Compute benchmark workflow with the release tag and binary SHA-256.

## Hardware correctness asset

Name the archive `expensive-kvm-qualification-x86_64.tar.gz`. It must contain exactly the following regular files at the archive root, with no symlinks, directories, or additional files:

| File | Purpose |
| --- | --- |
| `manifest.json` | Exact engine commit and SHA-256 of each other file |
| `kvm_integration` | Precompiled Rust test harness (12 ignored KVM tests) |
| `adversarial` | Precompiled Rust test harness (5 ignored hardware tests) |
| `vertical_slice` | Precompiled Rust test harness (6 ignored hardware tests) |
| `vmlinux` | Compatible x86-64 ELF Linux kernel |
| `guest-initramfs.cpio.gz` | Compatible guest test fixture |
| `guest-disk.ext4` | Non-sensitive guest test disk |

Manifest schema:

```json
{"engine_commit": "<40 lowercase hex characters>", "files": {"kvm_integration": "<64 hex>", "adversarial": "<64 hex>", "vertical_slice": "<64 hex>", "vmlinux": "<64 hex>", "guest-initramfs.cpio.gz": "<64 hex>", "guest-disk.ext4": "<64 hex>"}}
```

Build the test executables with the engine's pinned toolchain (`cargo test --workspace --locked --no-run --message-format=json` can enumerate the executable paths). Use the corresponding supported guest test artifacts, not the independent benchmark's simpler initramfs. Package and SHA-256 the public archive, then dispatch the manual Hardware correctness workflow using the exact release tag and archive hash. The workflow validates the archive entries and internal file hashes before executing the three test harnesses with `--ignored --test-threads=1 --nocapture`. Tests are fail-closed on count mismatch or timeout.

The archived tests exercise an explicitly identified engine build; the archive hash does not itself prove a reproducible source build. Additional snapshot/agent-workload performance, both kernel formats and dedicated-host security/performance qualification must be conducted separately.
