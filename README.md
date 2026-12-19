# expensive-bench

A standalone, public benchmark project for Linux hardware virtualization and compute runtimes. No private engine source or credentials are included.

## Current evidence

- **[238b9237 independently qualified](evidence/qualified-50467780083/README.md):** all 23/23 hardware tests and 120/120 same-host comparison executions passed (Expensive 50/50, Firecracker 50/50, native 20/20). See the [numerical summary](evidence/qualified-50467780083/summary.json). Nested KVM and synthetic workload; no global efficiency or commercial qualification claim.
- [KVM capability gate](https://github.com/piperland/expensive-bench/actions/runs/50399675402): real x86-64 guest execution, I/O, halt, guest memory write and dirty-page logging passed on a standard Ubuntu x64 hosted runner.
- [Discovery baseline](https://github.com/piperland/expensive-bench/actions/runs/50400473471): Firecracker v1.18.0 and native control; 70/70 successful executions, including five boot profiles and two batches each at concurrency 1, 2, 4 and 8. The [raw numerical record](evidence/discovery-50400473471/results.json) and input provenance are preserved in this repository.
- [Pinned reproduction](https://github.com/piperland/expensive-bench/actions/runs/50401439628): 70/70 executions and six observer regression tests passed with checksum-pinned inputs and process CPU accounting. The [numerical record](evidence/pinned-50401439628/results.json) is preserved. Pair future comparisons on one runner.
- [1e659fe9 hardware tests](https://github.com/piperland/expensive-bench/actions/runs/50409226212): 21/23 passed. [238b9237 initial comparison](https://github.com/piperland/expensive-bench/actions/runs/50467217313): 50/50 Expensive guests reached the correct numerical result and shutdown, but the benchmark guest lacked the engine-required shutdown protocol. All 50 exits were rejected. The original runs remain failed; this revision uses a new, common strict workload.

## Host qualification

On an x86-64 Linux machine with an accessible `/dev/kvm`:

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror probe/kvm_probe.c -o kvm-probe
./kvm-probe
```

The same probe runs in Actions. Device presence alone is not a pass.

## Reproduce the compute benchmark

Build the deterministic guest and obtain the exact public inputs from [the discovery record](evidence/discovery-50400473471/artifacts.json):

```sh
python3 guest/build.py --out assets
python3 bench/fetch.py --out assets --version v1.18.0 \
  --kernel-key firecracker-ci/20261216-389b9d58e0cc-0/x86_64/vmlinux-6.1.188 \
  --kernel-sha 008430db18218583a9aea5293711a92a1b0242754e8590c6afaed11bfe77f5d4 \
  --firecracker-sha 1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd
python3 bench/run.py --kernel assets/vmlinux --initramfs assets/initramfs.cpio \
  --firecracker assets/firecracker --native assets/init --out evidence-local
```

For a comparison, add `--expensive /path/to/approved-public-expensive-binary --expensive-sha SHA256`.
The new workload (schema 2) computes the prime count to 10,000 and one million xorshift64* steps, validates both external and engine qualification markers, and executes the same compiled guest on all three targets. Schema 1 sum-workload time measurements are not comparable. The Actions workflow accepts a public release tag in this repository and the checksum of its `expensive-linux-x86_64` asset. It reruns Firecracker and Expensive on the same host, rather than comparing separate runner allocations.

## Hardware correctness suite

The manual [qualification workflow](.github/workflows/qualification.yml) accepts an explicitly released, SHA-256-pinned asset named `expensive-kvm-qualification-x86_64-no-kernel.tar.gz` (upstream kernel fetched and checksum-verified separately) from this repository. For already published full archives, select `full` explicitly; the embedded kernel must byte-match the independently downloaded, pinned upstream kernel. See [binary handoff](docs/BINARY_HANDOFF.md). It runs 12 KVM integration, 5 adversarial and 6 vertical-slice ignored tests and fails closed unless the expected denominators pass. It does not require private Rust source to be fetched into the public runner.

## Measurement limitations

- Standard hosted runners are nested virtual machines, not dedicated bare metal. CPU model, host load and kernel vary between jobs. Absolute results are not claims of bare-metal performance or production tenant density.
- Cold readiness is measured from host launch to a verified, ordered guest marker. Full lifecycle includes guest shutdown and process reaping. The synthetic workload is not a real coding-agent session.
- Launch-process sampled RSS/PSS and wait4 CPU/RSS are complementary observations, not aggregate process-tree memory, total host memory, hypervisor/kernel allocation, or cloud billing. Missing PSS (including denied /proc access) is not zero; compare memory only with complete, equivalent process scope.
- The smoke matrix uses three samples per profile and two density batches: useful for iteration, not robust tail-latency conclusions. Larger controlled comparison runs are required for competitive claims.
- Public benchmark evidence is distinct from production security qualification. No network devices or untrusted customer code run in this benchmark.
- Only explicitly public, versioned runtime binaries and non-sensitive fixtures are accepted. No private repo clone, credentials, arbitrary external jobs, hosted workload service, or unlimited unbounded jobs.
