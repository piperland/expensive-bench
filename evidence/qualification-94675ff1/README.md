# Qualification 94675ff1 — independent hosted-runner results

Artifact release: [qualification-94675ff1](https://github.com/piperland/expensive-bench/releases/tag/qualification-94675ff1). The engine commit identifier is reported in the binary manifests; the private source has not been independently built from that commit here.

- [Hardware correctness](https://github.com/piperland/expensive-bench/actions/runs/50478490256): **FAIL, 22/23**. Integration 12/12, adversarial 5/5, vertical slice 5/6. The incremental dirty-page/divergent-clone regression failed. The previous passing baseline is not a substitute.
- [Compute benchmark](https://github.com/piperland/expensive-bench/actions/runs/50478491031): **PASS, 120/120** (50 Expensive, 50 Firecracker, 20 native).
- Optimized profile medians (3 samples per engine): readiness 187.817 vs 189.582 ms, full lifecycle 215.183 vs 651.400 ms, host CPU 199.277 vs 199.231 ms, per-process wait4 peak RSS 48276 vs 47372 KiB (Expensive vs Firecracker).
- Density batch mean wall time (Expensive vs Firecracker, ms): N=1 218.157/650.693, N=2 224.007/655.310, N=4 311.219/728.121, N=8 608.544/1040.682.
- Hosted runner was a nested KVM environment (AMD EPYC 9V45, four logical CPUs). This is not bare-metal capacity, production-isolation certification or a universal performance ranking. Different CPU models across engine versions prohibit cross-run attribution of absolute timing changes.
- Peak RSS remains worse, host CPU is effectively tied, the sampled PSS does not capture comparable process trees, and shutdown differences are part of the lifecycle result. Snapshot and real coding-agent performance remain unqualified. The ordinary test disk must not be substituted for the compiler-equipped coding-agent fixture.

Release remains an engineering handoff only. Production deployment and performance-supremacy claims remain on hold.
