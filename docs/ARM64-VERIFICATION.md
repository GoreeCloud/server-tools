# ARM64 runtime verification

Native GitHub-hosted Ubuntu 24.04 ARM64 job (ubuntu-24.04-arm), Rust 1.85.0, exact locked dependencies, source cache integrity checks, formatting, Clippy, workspace tests, native debug builds, ELF64 little-endian EM_AARCH64 header and CLI version and agent contract checks, and the existing full Linux CLI/integration regression suite. No emulation, cross-compiler or production host installation. The existing required Rust Linux verification job depends on ARM64 success, retaining its existing check identity and AMD64 checks. No continue-on-error or skipped ARM success path intended.

The source SBOM still marks x86-64 tree membership; its archive integrity check covers all locked packages. Independent structural SBOM validation and reproducible release manifest checks remain in the AMD64 job. ARM64 debug runtime success establishes evidence on the hosted image only, not arbitrary ARM hardware, other distributions, ARM64 release byte reproducibility, complete live collector coverage, signed provenance, MIPS acceptance or production qualification. Existing conditional unavailable-source tests retain their documented semantics. Candidate remains fail-closed; no automatically cleared gate from an unsigned CI log.

Reference: https://docs.github.com/en/actions/reference/runners/github-hosted-runners
