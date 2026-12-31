# Frontier XIV.1 v2 cgroup calibration plan

## Frozen boundary

Create `cto/frontier-xiv1-three-arm-v2` as a child of `067da4e160d6285c3203dd0e7fb9acbfc2d47ba4` (tree `370f3167374211007f2e90dfdf8c9907219f0954`). Preserve the v1 failure run/artifact, private engine candidate, existing prerelease and assets, historical refs, and both main branches. Publish one isolated branch and dispatch at most one standard public `ubuntu-24.04` run at $0. No retries or release edits.

## Diagnosis and design

`HierarchySampler._sample()` currently times cgroup reads plus `/proc` containment work from before the initial sample, while `start()` begins the measured wall interval after that sample. `stop()` records the last sample timestamp before its final containment scan. Thus overhead and wall boundaries differ. The 150 ms integration test then applies an empirical 5% ratio to a very short subprocess. The previous failed test did not persist numeric overhead, interval, sample count, or coverage, so the magnitude is unknown.

Keep the production requirements unchanged: sampling overhead <=5%, memory sample coverage >=90%, verified placement and cleanup, and complete lifecycle economics explicitly NOT QUALIFIED. Define consistent, non-padded measurement boundaries. Count every observer operation in overhead; do not exclude startup/final sampling or containment work. Keep startup/placement/setup components separately disclosed rather than silently dropped.

Separate evidence types:

1. **Deterministic contract tests:** fake clock/cgroup readers for exact 5% boundary, just-over-limit rejection, 90% coverage boundary, sample count, malformed/missing samples and fail-closed diagnostics. The actual `_run_in_cgroup` test continues to verify command execution, placement receipt, output, cleanup and receipt propagation, but its 150 ms duration is not used to claim empirical sampler performance.
2. **Empirical preflight calibration:** actual Linux delegated nested cgroups and production `_run_in_cgroup`, before assets/core suites/trials. Use fixed-work harmless subprocess payloads of increasing amounts (not `sleep` or a padded duration) to exercise short, medium and longer intervals. For every cohort record requested work, observed wall, observer overhead, overhead ratio, root/producer sample counts, coverage, placement observations, cleanup, and failure reasons. Apply the same 5%/90% gates to the designated empirical cohorts; any failed cohort blocks qualification. Keep these calibration records separate from competitive workload statistics.

If empirical measurements show the observer exceeds 5%, profile cgroup-read and process-containment costs separately, then optimize without reducing containment coverage or changing sample/coverage thresholds. Preserve all measured costs and failure receipts.

## Files

- `frontier14_1/runtime.py`: consistent monotonic boundaries, explicit per-sample and aggregate timing diagnostics, counts, coverage, and structured fail-closed errors.
- `frontier14_1/frontier14_1_cgroup_runner.py`: strict receipt schema and diagnostics validation.
- `frontier14_1/cgroup_preflight.py`: separate deterministic integration/empirical cohorts and complete passing/failing receipts.
- `frontier14_1/test_frontier14_1_contract.py`: deterministic boundary tests and retained real runner-path assertions.
- `frontier14_1/benchmark-integration-contract.json`: versioned calibration and receipt requirements.
- `frontier13-calc-repo/runner.py`: preserve failed sampler diagnostics in raw trial and terminal receipts without allowing invalid evidence to qualify.
- `.github/workflows/frontier-vii-c9398b3f-coding-agent-v3.yml`: add/sequence calibration as a blocking pretrial gate only; preserve exact historical tests, GNU/musl suites, fixture, isolation, workload, and stage order.

## Verification and execution gates

1. Verify the v2 parent and local failed-run evidence; retain all v1 artifacts unchanged.
2. Run deterministic tests, all 86 historical regression gates on pinned trees, existing XIII/orchestration/XIV suites, Python compilation, YAML parse, all shell syntax checks, and diff checks. Linux-only work remains mandatory in the single hosted run.
3. On hosted Linux, execute nested-cgroup calibration first. Require valid placement, cleanup, diagnostics, <=5% measured overhead and >=90% coverage in empirical cohorts before continuing.
4. Only then run both doctor gates, all 46 GNU/musl core tests, fixture validation, and exactly 66 trials (3 integration, 54 balanced primary, 9 isolated diagnostics). Any failure blocks later stages, preserves receipts, and is not retried.
5. Verify exact branch/commit/tree/attribution and protected refs. Push only the v2 branch normally; reuse the immutable three-asset XIV.1 prerelease; dispatch once. Preserve original artifact ZIP/logs and verify metadata, digest, size, CRC and safe members before extracting copies.

No complete lifecycle economics or superiority claim is allowed from incomplete scopes. Commercial release remains HOLD; production isolation remains NOT QUALIFIED.
