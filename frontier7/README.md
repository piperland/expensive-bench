# Frontier VII — independent experimental qualification

Candidate: `3aa1c106c1ce1599f0ac2021511674330b4fd712`. Previous hardware-qualified comparator: `4ffbc131db511f6101a9da579829271a7d465aa1`.

The workflow compares both candidate libcs with the same-host Frontier VI GNU/musl comparators and pinned Firecracker v1.18.0. It requires exact release asset sizes and SHA-256, archive manifests and member identities, and a pinned kernel. It preserves the earlier workflow and separates experimental hardware correctness from matched warm competition.

Expected denominators: 46 hardware tests (23 per target), 860 cold/density executions, 24 isolated warm batches, 104 isolated workers, and stateful agent and snapshot performance programs.

Matched Firecracker warm comparisons are explicitly BLOCKED: the standard qualification fixture does not supply the required shell, and the submitted memory comparison has unmatched process scopes. No matched-warm or production-security superiority claim follows from a green core run.

Memory reports are sequential sampled PSS across supervisor and reported live worker processes, not atomic host physical memory or capacity guarantees. Missing observations and insufficient observed worker coverage remain explicit.

This is a benchmark-only contract; private engine source and bundles must never be uploaded here. Do not dispatch before verifying the exact experimental prerelease assets.
