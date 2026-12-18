# Pinned reproduction — run 50401439628

Workflow commit: `25dead7f2883dc964faeb5e226d0737d66047fd4`.

Run: https://github.com/piperland/expensive-bench/actions/runs/50401439628

Artifact: `compute-benchmark-50401439628`, independently verified SHA-256 `35b3957bfe8647ff2176fd482e8996236c2ec69425bc835c878ecf26ef6be4f3`. This directory preserves the exact raw numerical report and associated provenance. The original workflow artifact also contains console logs, subject to GitHub artifact retention.

70/70 executions passed, including two batches each of 1, 2, 4 and 8 independent Firecracker instances, plus six observer regression tests passed. The pinned Firecracker v1.18.0 archive and Linux 6.1.188 kernel matched the SHA-256 from the discovery baseline. This runner was a nested four-vCPU AMD EPYC 9V74 instance (Microsoft hypervisor). These results are not directly comparable across heterogeneous runner allocations, and Expensive was not supplied.

Optimized profile, three measured Firecracker samples: median readiness 250.82 ms; median lifecycle 682.84 ms; median process user+system CPU 256.13 ms; median peak sampled process PSS 47,360 KiB. These are small-sample baseline observations, not production performance claims.
