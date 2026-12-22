# Frontier VII candidate c9398b3f — independent hardware qualification

Experimental only. Private engine source is not included; the standalone comparison scripts and their schema fixtures are supplied by the engine candidate and explicitly approved for benchmark publication. The CTO wrapper independently pins transport identities, validates the result matrix, and preserves raw evidence. It does not claim to be independently implemented VMM comparison logic.

- Candidate: c9398b3f6c0bece567a572d0d675504128f711a4
- Tree: cabfe397bc164380ac3c50b511b01b0c13103745
- Release: qualification-c9398b3f (six approved assets only, see checkpoint.json)
- Workflow: frontier-vii-c9398b3f.yml, manual dispatch only, Ubuntu 24.04 hosted runners.
- Core: historical KVM fixture, both libc variants, 46 hardware tests, 24 isolated latency batches (104 workers), SHA, 16-row verification/ingest cost matrix, snapshot, stateful agent.
- Cold comparison: original balanced 860-execution contract, same paired targets and controls as Frontier VII.
- Matched comparison: independently pinned versioned warm fixture; both libcs, 1/4/8 workers, concurrent and sequential, separate controlled resident phase for each concurrent cell. Coding-agent disk is generated and preflighted on runner with exact measured identities; no disk publication.
- Functional, per-engine controlled resident memory, comparative memory and production qualification are separate. Omitted or invalid PSS ratios never establish a memory advantage. No security or commercial certification.

Preflight: run `python3 -m unittest discover -s frontier7-c9398b3f -p 'test_*.py' -v` and `python3 frontier7-c9398b3f/scripts/test-bench-warm-comparison.py -v` on Linux, without executing engine binaries. Review the branch diff and six asset digests before fast-forwarding benchmark main. Dispatch only this workflow after founder-approved experimental prerelease is verified. Preserve prior workflows and historical evidence. No paid runners.
