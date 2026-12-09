# Native foundation — development candidate

Version 0.1.0-alpha.1 is an internal source version, not a release. Linux x86_64 is the initial runtime target; ARM64 remains unverified. Standard-library Rust only, no registry dependencies. Use trusted Linux procfs; the snapshot is the visible kernel view, not a cgroup budget or admission decision. Available parallelism is a process-visible estimate, not physical cores. Reads are capped at 64 KiB per file. No hostname, machine ID, user, private address, environment variables or arbitrary paths are returned. No network, daemon, writes to host configuration or privilege escalation.

Commands from reviewed checkout:
    cargo build --workspace --offline --locked
    target/debug/gc-server --help
    target/debug/gc-server --version
    target/debug/gc-server status
    target/debug/gc-server doctor
    target/debug/gc-server host snapshot
    target/debug/gc-server capability list

JSON schema 1; exit 0 success, 1 unavailable or output failure, 2 invalid command. Doctor checks only snapshot readability, never agent health. Unsupported commands fail without reflecting supplied arguments. Runtime evidence applies to a trusted host kernel, not hostile procfs mounts. No time guarantee for hostile filesystems. No Identity/Mesh or remote capabilities are enabled. UCLI remains the reusable utility owner; this narrow snapshot establishes the future server agent's readiness data contract rather than a new general CLI suite.

Upstream reference review: Linux kernel procfs documentation (https://docs.kernel.org/6.12/filesystems/proc.html) describes MemTotal/MemAvailable; Prometheus node_exporter collector/meminfo_linux.go (https://github.com/prometheus/node_exporter/blob/master/collector/meminfo_linux.go) delegates parsing to procfs. No upstream code or dependency imported; exact upstream revision/license and deeper qualification remain required before reuse. The narrow original parser is limited to numeric fields and strict units. No custom security protocol.

Validation: cargo fmt, clippy, workspace tests, real binary smoke test. CI must pass before protected-main integration. No deployment or production authorization.
