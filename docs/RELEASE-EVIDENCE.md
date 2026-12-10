# Release evidence foundation (alpha)

Run from a trusted checkout with Python 3.11+ and Rust/Cargo 1.85:

    cargo fetch --locked
    python3 -B tools/release_evidence.py check
    python3 -B tests/release_evidence.py

The checked-in inventory and CycloneDX 1.6 source SBOM describe ALL locked Cargo packages and their lockfile edges (including inactive platforms); Linux x86_64 cargo tree membership separately marked, including build/dev dependencies. SHA-256 hashes describe crate source archives, not compiled binaries. Cargo metadata declarations record license expressions, not a license compliance finding. Registry archive checksums compared to Cargo.lock; each regular extracted file compared to its archive, unsupported entries and extra files refused except Cargo metadata markers. No archive extraction or source modifications by generator. Fixed package/entry/size limits. Source layout and unique package names deliberately constrained; review future changes rather than silently widening. Offline locked metadata and tree used after fetch. No absolute source paths, host identity, timestamps or credentials in outputs. Trusted checkout, registry cache and cooperative filesystem required; concurrent adversarial cache modification not prevented.

Regenerate after reviewed dependency changes using inventory and sbom modes, review diff, run check; redirect to a temporary output first. CI fetches all locked target packages, verifies committed evidence and fixture denials before compiling. This is an unsigned source SBOM, not a binary scan, independent provenance, full schema validation, advisory scan, license compliance review or release authorization. No OS packages, external utilities or toolchain composition asserted. Full advisory data, license notices, ARM64 runtime, reproducible binary builds, signed provenance, rollback, MIPS and Candidate gates remain pending. No release tag or production install. Reference https://cyclonedx.org/docs/1.6/json/ and https://doc.rust-lang.org/cargo/commands/cargo-metadata.html.
