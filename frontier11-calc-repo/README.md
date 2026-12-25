# Frontier XI: Paired Interleaved `calc-repo-build-test-v1` Competitive Runner (v2)

Isolated competitive benchmark candidate on `piperland/expensive-bench@c7c3027f1d37a5f4b9955bca6e541e2c92219364` comparing:
- **Expensive** `c9398b3f6c0bece567a572d0d675504128f711a4` (frozen `coding_agent_eval` binary)
- **Firecracker** `v1.18.0` (frozen `run-coding-agent-firecracker-v3.py` wrapper)

## Corrective Qualification Gates Enforced (v2)
1. **Complete `cgroup v2` accounting (`--competitive`)**: Verifies `cpu`, `memory`, and `io` controllers in **both** the delegated parent (`cgroup.subtree_control`) and every trial child (`cgroup.controllers`) before spawning the VM. Zero RSS-to-cgroup substitution and zero fallback for unavailable I/O; missing accounting marks the trial/session `INCOMPLETE_HOLD`.
2. **Whole-trial vs. useful-work separation & disjoint timing**: Whole-trial `cgroup v2` CPU/I/O counters are scoped strictly to `whole_trial`, while unobservable per-phase CPU/I/O from frozen binaries are explicitly marked `UNMEASURED_FROZEN_BINARY` (`null`). Producer phase disjointness (`sum(10 phases) <= producer_total_wall_ms + 2.0 ms`) and step-to-phase alignment (`restore_to_first_cmd_ms == steps.restored_first_cmd.elapsed_ms`) are verified. `disk_clone_ms` is measured separately for both arms.
3. **Exact per-engine provenance**: Never injects assumed `guest_path` metadata for Expensive. Firecracker records observed preflight `guest_path="/usr/bin:/bin"` and `debugfs` persistence; Expensive records `frozen_binary_explicit_gcc_path` (`guest_path=null`) and its internal `work_disk` byte scan. Expected initial test failure (`FAIL pow(3,4)=3`, `TESTS_FAIL:1`, `EXIT=1`) is tracked distinctly from harness failure.
4. **Pre-execution schedule check-in, atomic checkpointing, & accurate SIGKILL/OOM classification**: Writes `schedule.json` and an initial 30-trial `UNATTEMPTED` `bundle.json` before Pair 1, checkpoints `bundle.json` and `summary.json` atomically after every trial, and classifies `SIGKILL` as `OOM_KILLED` only when `cgroup v2 memory.events` shows `oom_kill > 0` or `oom > 0` (otherwise `UNKNOWN_SIGNAL_TERMINATION`).
5. **Independent strict CLI validation**: `validator.py --competitive` independently requires 15 matched `AB`/`BA` pairs (30 trials, zero `UNATTEMPTED`), valid pinned SHA-256 identities, and complete `cgroup v2` counters.

## Offline Verification
```bash
python3 -m unittest discover -s frontier11-calc-repo -p 'test_*.py' -v
```
