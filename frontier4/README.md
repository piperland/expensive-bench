# Frontier IV: 5da91f2d experimental qualification

Manual `frontier-iv.yml`, scope `all`, exact five release assets in
checkpoint.json. Only approved binary handoffs; no private source, bundle,
kernel, or agent disk. The two jobs are separate nested-KVM hosts.

- Comparison: 2 supervised runtime smokes, 10 warmups, 100 timed single-VM
  executions and 750 independent cold VM density executions (10 batches per
  target at N=1,2,4,8). Compare both current runtime targets with both
  d0651929 targets and Firecracker v1.18.0 on the identical host. Full
  lifecycle and post-workload tail are separate; report CPU per completed
  workload and batch throughput. Launch-PID RSS is not total host memory.
- Qualification: 46 KVM tests; the four established performance programs;
  12 experimental cross-process warm batches, 52 workers total (both CLI
  targets, N=1,4,8, two reps). This benchmark uses trusted fixtures and the
  actual environment-variable execution contract. Worker functional
  responses, PID/PGID, confinement telemetry and cleanup are verified;
  measurements exclude some coordinator costs and are not synchronized
  across workers. No hostile peer access test, network/HTTP readiness
  measurement, or independently enforced cgroup tenant limit is claimed.
- Production isolation: NOT_QUALIFIED. Firecracker warm and coding-agent
  comparators: NOT_RUN. No public commercial release or infrastructure
  spend. Report failures and missing metrics, not estimated wins.
