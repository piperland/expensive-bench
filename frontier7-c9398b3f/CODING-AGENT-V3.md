# Coding-agent-only closure

Prior matched v2 run 51071935856 passed 12/12 warm cells and all six concurrent resident-memory cohorts per engine. Comparative PSS is not qualified. Original artifacts and all prior core/cold results remain authoritative; no rerun of those gates.

The Firecracker coding-agent transcript records collect2 unable to find ld. The guest builder's Expensive virtio shell initializes PATH=/usr/bin:/bin; the Firecracker serial CMD shell does not. The host chroot preflight initializes the same PATH; the fixture package manifest contains /usr/bin/ld and both GCC and assembler. This identifies an environment-contract discrepancy, not evidence of VMM snapshot corruption. Hardware confirmation remains pending.

V3 normalizes the PATH on every Firecracker command, preflights actual compile-link-execute against the guest fixture, preserves exact transcripts, and stops before snapshot on a failed prerequisite. The intentionally failing initial test must execute after successful compilation. A corrected compile and test, restored executable, follow-up tests and actual ext4 marker are required for PASS. No weaker acceptance gate; no fixture asset or engine changes. Extra preflight time is explicitly disclosed; no coding-agent speed ratio is authorized.

Only this new manual workflow is to be dispatched, after normal fast-forward by the authenticated operator. Commercial and production acceptance remain HOLD.
