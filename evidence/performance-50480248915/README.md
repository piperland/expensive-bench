# Extended performance diagnostic: 94675ff1

[Run 50480248915](https://github.com/piperland/expensive-bench/actions/runs/50480248915), artifact 17306647117, SHA-256 2cfbd8e57b93383c84f7ab56de1c6987e80b0b0911ebda0ae44b9ce6377bb9c8.

Overall **FAIL**. Scope: snapshot-only, not coding-agent qualification. KVM probe, seven harness tests, and all pinned input digests passed on the standard nested-KVM Ubuntu 24.04 runner (AMD EPYC 9V45, four logical CPUs).

| Program | Outcome | Observation |
|---|---|---|
| SHA-256 | PASS | 8/8 validated digest-prefix/size/chunk combinations; 2,006.88–2,112.60 MiB/s |
| Dense memfd ingestion | PASS | 128 MiB p50 99.58 ms, 256 MiB p50 197.74 ms, five samples each |
| Snapshot | FAIL | Guest reached ready, snapshot save returned successfully, then benchmark aborted at snapshot_bench.rs:241:58 with ENOENT. No completed snapshot metrics. |
| Coding agent | NOT_RUN | Separate approved compiler-equipped disk unavailable. |

The snapshot failure is distinct from the previously observed hardware incremental dirty-page regression. The error is consistent with a stale artifact path in the benchmark; current source must be inspected before declaring root cause closed. This is not a claim of a failed snapshot save or measured restore latency. Both the correctness regression and the performance instrumentation failure require remediation. No Firecracker comparison was performed in this diagnostic. Historical evidence bundled by the workflow is not evidence of this run. The workflow now restricts uploaded paths to current-run evidence only.
