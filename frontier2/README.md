# Frontier II — ff3e1c6f
This independent, manually dispatched, standard Ubuntu 24.04 hosted runner campaign preserves the original Frontier campaign. It uses only the five approved, digest-pinned public handoff files; the private Git bundle is never a release asset, input, or workflow artifact. Checkpoint manifest labels are provenance claims; the CTO separately restored and inspected the private bundle but did not rebuild the released binaries from source.

Qualification uses exact 12/5/6 ignored test denominators for each actual GNU and static-PIE musl suite (46 total). It checks archive and every member digest, declared target, ELF architecture/interpreter/dynamic dependencies, common guest fixture hashes and pinned external kernel. Only GNU performance programs were delivered; four programs (SHA, ingestion, snapshot, coding evaluation) are run once, with the previously repaired ephemeral compiler fixture. Fixture build failure remains NOT_RUN and aggregate FAIL. The disk is never uploaded. All evidence includes raw logs and host identity. No new spend.

Comparison: one runner allocation, no assumption that it is an EPYC 7763. Same kernel, 128 MiB, one vCPU and common guest workload. Five targets: c0ea09cc GNU, d97cf2c6 GNU, ff3e1c6f GNU, ff3e1c6f musl, Firecracker v1.18.0. Two cmdline profiles; 10 timed, position-balanced rounds for each profile. Four-target density (c0, new GNU/musl, Firecracker), four balanced batches per N=1,2,4,8.

Separately, eight position-balanced ablation variants (four per libc) on the optimized profile:
- default: ACPI on, CPUID filter on
- cpuid_off: ACPI on, CPUID filter off
- acpi_off_guest_off: ACPI off, CPUID filter on, guest cmdline acpi=off (combined guest policy and table-emission intervention)
- acpi_missing_negative_control: ACPI off, CPUID filter on, original guest cmdline (reproduction of old missing-RSDP configuration, not a production recommendation)

The exact configured environment and cmdline are recorded per observation; same binary per libc. The previous GNU binaries run with no candidate-only knobs. Both runtime warmup stages fail closed and report NOT_RUN counts rather than repeatedly benchmarking a known broken variant. Denominator: 10 warmups + 100 timed comparisons + 240 density workers + 8 ablation warmups + 64 timed ablations = 422. Partial results are written atomically after each round. Paired differences exclude failed cells but the aggregate denominator never does. Ten/eight rounds are diagnostic, not proof of global p95 superiority.

Warm snapshot restores exclude initial ingestion; first-command/HTTP timings separately reported. No independent Firecracker snapshot/coding comparison is supplied in this campaign. Full lifecycle includes differing guest shutdown behavior. Sampled smaps/PSS is launch PID only and incomparable across different process trees; wait4 RSS is not aggregate capacity. The user must not infer general performance supremacy or multi-tenant readiness from these results.

Local checks: existing and new harness unit tests, actual three handoff archives/member/ELF target validation, both released runtime digests/linkage, both target-specific host adversarial suites (7/7 each), exact ignored test discovery (23 each), private bundle clean clone and fsck. No local /dev/kvm; Ubuntu hardware tests and compiler fixture preflight remain pending.
