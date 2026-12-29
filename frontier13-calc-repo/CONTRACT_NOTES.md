# Frontier XIII.1 contract notes

## Fixed plan

- The study contains 1 Stage 1 triplet, 18 primary triplets, and 3 diagnostic
  triplets: 66 scheduled trials total. Stage 1 retains the XII v2 `A,B,C`
  order. Primary order contains each A/B/C permutation exactly three times.
- Diagnostic order is frozen in each schedule before execution as
  `ABC`, `BCA`, `CAB`. This gives each diagnostic variant one occurrence at
  each position.
- Diagnostic arms are noncompetitive and never contribute to primary paired
  comparisons. Stage 1 and primary must not record diagnostic memory samples.
- XII v2's resource, cgroup, timing, persistence, placement, cleanup,
  checkpoint, status, and terminal-evidence validation remains required.

## Explicit configuration interpretation

- Primary A is bound to its supplied SHA and source/instrumentation commit.
  `EXPENSIVE_WORK_DISK_COPY_MODE` and `EXPENSIVE_PROFILE_PHASE` are removed
  from its child environment; no source tree or base engine commit is inferred.
- Primary B is bound to its supplied SHA, source commit, and tree. It receives
  `EXPENSIVE_WORK_DISK_COPY_MODE=physical`; profiling stays unset so the
  candidate's verified default-off behavior is preserved.
- Diagnostic profile baseline uses its supplied SHA and source/instrumentation
  commit, with `EXPENSIVE_PROFILE_PHASE=1` and copy mode unset to isolate the
  profiling-only baseline. The two optimized diagnostic arms use the supplied
  optimized binary, profiling enabled, and explicit `physical` or `auto` copy
  mode respectively.
- The only stage-specific identity fields asserted are the values supplied
  in the task. The runner does not synthesize an A source tree, shared frozen
  engine commit, or any other executable identity.

The profiling-only baseline is the Workstream A binary from commit
`3e2f8fffaf44b5a39fa568976ed3d0f8f4c0b43f`, before Workstream D added the
FICLONE copy-mode implementation. Its copy-mode environment remains unset;
the report records actual producer copy-method evidence where available and
does not infer filesystem allocation from the config.
