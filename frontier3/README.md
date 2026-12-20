# Frontier III: d0651929 corrective qualification

Run manually through `frontier-iii.yml`, scope `all`, after the five
digest-pinned assets in checkpoint.json are available. No source, Git bundle,
kernel, or coding-agent disk is published. This is a scoped correction run,
not production certification.

- Qualification job: 23/23 KVM tests per GNU and musl (46 total); GNU
  memfd ingestion, snapshot benchmark and coding-agent evaluation. The latter
  uses the upstream ephemeral fixture recipe in frontier/. Missing fixture
  is NOT_RUN and fails the scoped gate.
- Comparison job: two independent supervised experimental-profile CLI
  smokes first; then the existing 422-run counterbalanced design, including
  candidate GNU/musl, earlier c0ea09cc / ff3e1c6f GNU and Firecracker v1.18.0,
  density and ACPI/CPUID ablations. Timed comparisons use the direct path.
- The TL delivered manifest schema 1 and only three performance programs.
  Validate this exact format, digests, sizes, targets and ELF linkage;
  do not silently accept other layouts. SHA-256 performance benchmark is
  NOT_PROVIDED and complete performance qualification remains INCOMPLETE,
  even if the corrective gate passes.
- Preserve raw evidence and per-host provenance. Compare paired outcomes on
  the same host; runner noise, nested KVM, in-process CoW measurements and
  differing isolation profiles preclude bare-metal density or cost claims.
