# Independent Expensive Engine qualification — c0ea09cc

Engine handoff commit label: c0ea09ccc20822c408d83f4d8c6a6462de5fd776. Benchmark repository commit: 4bd4452d91751515f7385272a04754b5784856af. Release: https://github.com/piperland/expensive-bench/releases/tag/qualification-c0ea09cc. The binary handoff manifests and SHA-256 digests were checked; this is not an independent build of the private engine source.

## Corrected runs
- https://github.com/piperland/expensive-bench/actions/runs/50483069558 — PASS, 23/23 KVM tests; 12 integration, 5 adversarial, 6 vertical slice. E-064 regression explicitly passed.
- https://github.com/piperland/expensive-bench/actions/runs/50482938327 — PASS, 120/120 synthetic compute executions.
- https://github.com/piperland/expensive-bench/actions/runs/50483080561 — PASS_REQUESTED_SCOPE, SHA-256, memfd ingestion and snapshot benchmark. Coding-agent NOT_RUN.

Two earlier dispatches failed at download due to wrong asset filenames, not an engine failure. The corrected run artifacts are archived here with their original bytes and digests.

## Same-host Expensive versus Firecracker v1.18.0
Intel Xeon 6975P-C, four logical CPUs, nested KVM, Ubuntu hosted runner, same pinned kernel and deterministic guest, optimized profile, three samples per engine.

| Metric | Expensive | Firecracker |
|---|---:|---:|
| Ready (ms) | 253.307 | 239.463 |
| Result (ms) | 258.928 | 244.629 |
| Lifecycle (ms) | 282.043 | 712.054 |
| CPU (ms) | 266.187 | 254.408 |
| Per-process wait4 peak RSS (KiB) | 47852 | 47244 |

Expensive has 5.78% slower cold readiness, 4.63% more host CPU, 608 KiB higher wait4 peak RSS, and 2.52x shorter full lifecycle. Much of the lifecycle gap is shutdown after result: medians 23.11 ms vs 468.63 ms. This is not a useful-work-throughput win or equivalent teardown-work comparison by itself.

Mean density batch wall time (two batches per engine/concurrency, ms): N=1 277.398/711.645, N=2 297.385/719.092, N=4 388.317/750.556, N=8 766.963/1106.442. These include shutdown. No physical-host density or per-workload cost claim. No causal cross-version speedup inferred from separate host CPU models.

## Snapshot results (separate Intel Xeon Platinum 8573C hosted KVM runner)
| 128 MiB guest | 1 vCPU | 2 vCPU |
|---|---:|---:|
| Cold ready (ms) | 846.337 | 797.944 |
| Snapshot create (ms) | 389.216 | 378.798 |
| Memory allocated (MiB) | 34.430 | 35.684 |
| Median restore (ms, 4 live clones) | 106.475 | 106.458 |
| Repeated restores | 10/10 | 10/10 |
| Mean incremental PSS, clones 2–4 (MiB) | 1.181 | 1.595 |
| Final process PSS (MiB) | 20.332 | 23.074 |

Every live clone passed divergent writes and HTTP, file descriptor count 4->4 for both groups. Physical allocation reduction relative to logical 128 MiB: 73.10% and 72.12%; no assertion about actual backend provisionable capacity. First clone incurs shared ingestion footprint, so the subsequent-clone PSS increment is not a per-VM memory allocation requirement. Restore duration excludes subsequent first command (~25ms) and HTTP readiness measurement (~50ms). No Firecracker snapshot benchmark yet.

Peak SHA-256 1435.17 MiB/s; dense ingestion p50 137.48ms (128 MiB), 274.83ms (256 MiB), five samples each. Different CPU from earlier diagnostics.

## Outstanding
Production isolation qualification, representative coding-agent evaluation, fair end-to-end comparative snapshot/restore, same-host linking ABI A/B, sustained throughput and broader workload/platform coverage. Do not treat this report as a universal performance-supremacy or commercial-deployment clearance.

The compute archive also contains historical reports copied by the existing workflow; only its top-level current summary and results/results.json are used for this report.
