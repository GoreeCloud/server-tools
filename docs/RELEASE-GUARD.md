# ReleaseGuard build and advisory evidence

Run in trusted clean source checkout with Cargo 1.85 and Python 3.11+ after cargo fetch --locked:
    python3 -B tools/reproducible_build.py
    python3 -B tests/release_guard.py
    python3 -B tools/advisory_evidence.py --query-public-versions

Build check verifies existing dependency inventory, snapshots the committed build source twice at distinct source and target paths, uses pinned Rust/Cargo 1.85, offline locked release builds, two jobs, SOURCE_DATE_EPOCH from commit, compiler path remapping and fresh build directories, verifies ELF64 x86-64 and compares SHA-256 and sizes of both binaries. Output JSON is an unsigned manifest for the exact commit. Temporary build outputs cleaned up; no install or publication. Same-host evidence only, shared compiler/linker/cache and host configuration, no independent host or signed provenance. Trusted checkout/cache/host; not a sandbox. CI runs build comparison before debug regressions.

Explicit online advisory query sends only public locked crates.io package names/versions to OSV querybatch over HTTPS, no workspace names, private files or credentials. Checks one response per input, refuses paginated/unknown/incomplete shapes and reports advisory IDs. Exit 0 no matches returned, 1 matches require review, 2 unavailable/unsupported; no claim of complete vulnerability coverage, exploitability, database freshness or absence of other advisories. A missing or partial response cannot pass. Online query is not a required CI check; review current response for Candidate gate separately. No dependency changes. References https://google.github.io/osv.dev/post-v1-querybatch/ and https://doc.rust-lang.org/rustc/remap-source-paths.html.

Build evidence now hashes binaries through a bounded regular-file descriptor, compares identity/metadata before and after reading, and checks the ELF64 little-endian x86-64 header profile. No executable is launched by the evidence reader. Header checks are not exhaustive ELF validation, signature verification, or release qualification.

Native ARM64: use --target aarch64-unknown-linux-gnu on an ARM64 Linux host. Default AMD64 remains compatible. Both target jobs require matching native release pairs, separate unsigned manifests, exact host/compiler match. No cross-target equality or independent origin claim.
