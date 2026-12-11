# ARM64 runtime verification

Native GitHub-hosted Ubuntu 24.04 ARM64 job (ubuntu-24.04-arm), Rust 1.85.0, exact locked dependencies, source cache integrity checks, formatting, Clippy, workspace tests, native debug builds, ELF64 little-endian EM_AARCH64 header and CLI version and agent contract checks, and the existing full Linux CLI/integration regression suite. No emulation, cross-compiler or production host installation. The existing required Rust Linux verification job depends on ARM64 success, retaining its existing check identity and AMD64 checks. The required job runs even after ARM64 failure or skip, and explicitly rejects any ARM64 result other than success. No continue-on-error.

The source SBOM still marks x86-64 tree membership; its archive integrity check covers all locked packages. Independent structural SBOM validation remains in the AMD64 job. Both jobs now compare two fresh native release builds. ARM64 debug runtime success establishes evidence on the hosted image only, not arbitrary ARM hardware, other distributions, independent-host ARM64 byte reproducibility, complete live collector coverage, signed provenance, MIPS acceptance or production qualification. Existing conditional unavailable-source tests retain their documented semantics. Candidate remains fail-closed; no automatically cleared gate from an unsigned CI log.

Reference: https://docs.github.com/en/actions/reference/runners/github-hosted-runners

## ARM64 release evidence

Run python3 -B tools/reproducible_build.py --target aarch64-unknown-linux-gnu on a native Linux ARM64 host. Default remains x86_64-unknown-linux-gnu. Explicit target must match host and pinned compiler host. Stable descriptor-based ELF evidence checks the selected machine. Two distinct clean release builds must match sizes and SHA-256 for both executables. Manifest comparison permits only same-target comparisons; Candidate --arm64-builds FIRST SECOND records separate unsigned exact-revision evidence. No automatic removal of runtime or provenance blockers, no deployment, no publishing of binaries. ARM64-specific dependency tree inventory remains pending; existing all-lock source archive verification unchanged.
