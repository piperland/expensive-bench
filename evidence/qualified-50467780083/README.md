# Expensive 238b9237 — Independent nested-KVM qualification

Engine: 238b92374542ce31f331022332a705235aa06123
Harness: e88bb4584d5b90bba07d1ba3e35e0b38b8b37638
Release: https://github.com/piperland/expensive-bench/releases/tag/qualification-238b9237
Hardware: https://github.com/piperland/expensive-bench/actions/runs/50467726305
Comparison: https://github.com/piperland/expensive-bench/actions/runs/50467780083
Original failed comparison (schema 1): https://github.com/piperland/expensive-bench/actions/runs/50467217313

## Correctness

Real KVM capability probe passed. All 23 ignored tests executed and passed: KVM integration 12/12, adversarial 5/5, vertical slice 6/6. Runtime comparison 120/120 (Expensive 50/50, Firecracker v1.18.0 50/50, native 20/20; includes warmups and independent density workers). Each of the 50 Expensive CLI logs reports OrderlyShutdown and Qualified. Both checksums were independently verified against the listed GitHub artifact digests.

The original failed comparison completed the correct sum on all 50 Expensive guests with no sigtimedwait EPERM, but lacked the guest qualification markers and exited GuestReset. The corrected common schema-2 guest computes a real prime sieve to 10,000 and one million xorshift64* steps, validates the exact known checksum, emits both marker protocols and requires strict engine qualification. The earlier failed run remains failed; schema 1 and 2 timing numbers are not comparable. The already public full qualification archive was selected explicitly; the embedded kernel matched the independently downloaded pinned upstream kernel. No additional binary upload.

## Optimized profile (3 measured samples each)

Host: AMD EPYC 7763 64-Core Processor, 4 logical vCPUs, nested KVM under Microsoft hypervisor. Both VMMs have one vCPU and 128 MiB guest RAM. Values are medians except where specified.

| Metric | Expensive | Firecracker | Native |
| --- | ---: | ---: | ---: |
| Readiness (ms) | 295.421 | 301.828 | 0.522 |
| Result (ms) | 300.438 | 307.326 | 3.372 |
| Lifecycle (ms) | 326.485 | 706.634 | 3.451 |
| Host CPU (ms) | 308.774 | 314.261 | 3.306 |
| Guest work (ms) | 2.905 | 2.893 | 2.843 |
| wait4 max RSS (MiB; NOT aggregate) | 46.355 | 46.012 | 19.539 |

## Independent-worker density (mean of two batch wall times, ms)

| N | Expensive | Firecracker |
| --- | ---: | ---: |
| 1 | 322.885 | 701.589 |
| 2 | 393.583 | 781.376 |
| 4 | 544.432 | 913.400 |
| 8 | 1130.647 | 1302.491 |


## Scope and limitations

Three measured samples per profile and two batches per level are exploratory, not strong tail statistics. Nested KVM is not bare metal. The host CPU is limited and the guest workload is synthetic, not a production coding agent. No commercial isolation, density-capacity, or cost leadership claim. Launch-PID PSS is incomplete (the engine's non-dumpable worker can deny access); do not compare the apparent Expensive PSS numbers to Firecracker. Sampled RSS, wait4 maximum and child self-reported RSS do not establish aggregate provisionable capacity. No claim of world's best. Private engine source is not present in this evidence archive.
