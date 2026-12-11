# Release evidence foundation (alpha)

Run from a trusted checkout with Python 3.11+ and Rust/Cargo 1.85:

    cargo fetch --locked
    python3 -B tools/release_evidence.py check
    python3 -B tests/release_evidence.py

The checked-in inventory and CycloneDX 1.6 source SBOM describe ALL locked Cargo packages and their lockfile edges (including inactive platforms); Linux x86_64 and aarch64 Cargo tree membership separately marked for normal/build/dev and normal/build edges. SHA-256 hashes describe crate source archives, not compiled binaries. Cargo metadata declarations record license expressions, not a license compliance finding. Registry archive checksums compared to Cargo.lock; each regular extracted file compared to its archive, unsupported entries and extra files refused except Cargo metadata markers. No archive extraction or source modifications by generator. Fixed package/entry/size limits. Source layout and unique package names deliberately constrained; review future changes rather than silently widening. Offline locked metadata and tree used after fetch. No absolute source paths, host identity, timestamps or credentials in outputs. Trusted checkout, registry cache and cooperative filesystem required; concurrent adversarial cache modification not prevented.

Regenerate after reviewed dependency changes using inventory and sbom modes, review diff, run check; redirect to a temporary output first. CI fetches all locked target packages, verifies committed evidence and fixture denials before compiling. This is an unsigned source SBOM, not a binary scan, independent provenance, full schema validation, advisory scan, license compliance review or release authorization. No OS packages, external utilities or toolchain composition asserted. Full advisory data, license notices, ARM64 runtime, reproducible binary builds, signed provenance, rollback, MIPS and Candidate gates remain pending. No release tag or production install. Reference https://cyclonedx.org/docs/1.6/json/ and https://doc.rust-lang.org/cargo/commands/cargo-metadata.html.

## Dual-target inventory schema 2

All-lock edges are unchanged and are not target-specific edges. The inventory now lists both Linux targets, with separate per-package boolean membership for normal/build/dev and normal/build (release-tree) Cargo queries using Rust/Cargo 1.85.0. Both queries are independently resolved for each target, with subset checks and required workspace membership. The original AMD64 tree flag remains; the former single target field is replaced by targets and schema increments to 2. CycloneDX 1.6 custom properties mirror each of the four membership flags, not compiled-binary composition. Cargo tree normal/build membership is an estimate of the selected dependency tree, not a list of linked objects, and includes build-time packages. The full lockfile graph and archive hashes retain inactive targets. Both native CI jobs regenerate and compare the committed inventory and SBOM and run the graph fixtures; AMD64 also runs the existing independent structural schema validation. No dependency version changes or release authorization.

## Pinned detached build evidence (development)

Verify a separately retained exact manifest hash and exact bare Ed25519 public-key file hash, a detached SSHSIG in namespace goreecloud-server-tools-build-evidence-v1, and both local ELF binary hashes using the existing manifest and binary checks:

    python3 -B tools/verify_build_signature.py MANIFEST SIGNATURE PUBLIC_KEY MANIFEST_SHA256 KEY_SHA256 ABSOLUTE_BINARY_DIR

The caller must independently retain both pins; do not derive them solely from untrusted supplied files. Public key is exactly one bare Ed25519 line (no options/comments), LF terminated. Verifies exact raw manifest bytes, not a rewritten JSON object. Existing manifest flags remain unsigned-build observations; the separate verifier reports signature and byte matching, not builder identity, independent reproduction, freshness, Identity enrollment, release authorization or production admission. Signing remains external and separately authorized. Trusted quiescent input directories required; bounded file reads and repeated observations are not atomic. Tests use ephemeral software keys and synthetic ELF headers only; no real key enrollment or artifact execution.
