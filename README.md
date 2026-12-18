# expensive-bench

Reproducible, standalone qualification of Linux hardware virtualization and compute runtimes.

## Scope

This independent benchmark project contains a real KVM capability probe and will host reproducible, versioned benchmark fixtures and comparisons of publicly supplied runtime binaries. It is not a hosted compute service, a proxy for private CI, or a claim of competitive superiority.

The first gate is a real x86-64 KVM guest execution: open `/dev/kvm`, check the API, create a VM and vCPU, map guest RAM, execute a tiny guest, validate its I/O and halt, and verify its dirty-page log. Device presence alone is not a pass.

## Run locally

On an x86-64 Linux machine with an accessible `/dev/kvm`:

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror probe/kvm_probe.c -o kvm-probe
./kvm-probe
```

GitHub Actions uses a standard Ubuntu x64 runner to check the same gate. Nested-virtualization results are explicitly distinguished from bare-metal performance evidence. Runner availability and performance are not guaranteed.

## Evidence policy

- No private source, credentials, or proprietary workload data belong here.
- Only explicitly public, versioned runtime binaries and non-sensitive fixtures may be benchmarked.
- Publish runner metadata, checksums, exact commands and raw measurements; report unsupported configurations and failures.
- Keep runs bounded and relevant to this benchmark project. No remote shell, arbitrary external jobs, or production workloads.
- A successful probe qualifies the host only, not any particular runtime or production isolation guarantee.
