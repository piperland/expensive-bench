# Matched-only qualification correction

Original run: 51066739430, benchmark commit b1c25ff42e7bff32818db4e6fd0948c5fb12aba9. Engine candidate c9398b3f and its existing six-asset release are unchanged.

- Core KVM and cold/density jobs passed. Preserve that evidence and do not rerun them.
- Both warm subreports passed every functional cell. The CTO wrapper incorrectly read capacity descriptors at comparison root instead of comparison.metrics; the previous synthetic test represented the wrong layout. V2 checks the real nested descriptors, cohort size, and rejects invalid/unmatched PSS ratios.
- The original Firecracker coding-agent producer accepted incomplete DONE prefixes and checked output substrings; it did not record serial command outputs or exit codes. The hardware result showed four failed steps and false persisted-disk verification. The precise cause is unproven. V2 enforces complete line frames, records exact outputs and exit codes, checks exact expected lines, records a guest fixture preflight, and verifies the final marker via an ext4 file read. It retains failure evidence and does not weaken the parent validator. The preflight adds explicitly reported time; no matched coding-agent speed claim is authorized.
- One manual-only Ubuntu 24.04 matched job reruns the same controlled fixtures and candidate binaries. No release changes or private engine changes. Functional, per-engine controlled memory, and comparative PSS gates remain distinct. Production isolation and commercial release remain HOLD.
