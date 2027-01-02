# Changelogs

## 2026-12-08 — Planning baseline
I establish independent Server Tools scope, 16 modules, nine signature features, architecture, integration boundaries and eight roadmap gates. No runtime implementation, official release or production deployment.

## Development candidate — native CLI foundation

Four local read-only commands and versioned JSON contracts; no remote execution or daemon.

## Pulse and NetScope development candidate

Add health check and network inspect, provisional threshold semantics and missing-telemetry coverage.

## StorageCore and ServiceFlow development candidate

Add bounded fixed-command adapters, capacity assessment and privacy-minimized service state counts.

## LogStream and InfraSense development candidate

Add bounded journal priority sampling and typed cross-module diagnostic aggregation.

## Preflight and ProofOps development candidate

Add typed readiness checks and independently testable exact-payload integrity receipts.

## TaskEngine development candidate

Add cooperative single-writer durable local diagnostic queue with explicit recovery.

## TimeTrace development candidate

Add explicit private history capture/list/verify/compare/recover and local integrity records.

## DriftSense and ResourceIQ development candidate

Add read-only historical shape assessment and guarded capacity estimates.

## ConfigGuard and RestorePoint development candidate

Add scoped storage policy management, verified checkpoint and recovery copy.

## RecoveryCore and SelfHeal development candidate

Add local recovery verification and evidence-backed advisory plans.

## EndpointWatch and CrossEngine development candidate

Add bounded loopback connectivity and local interoperability discovery.

## SecureOps development candidate

Add selected read-only kernel control assessment and IPv6 loopback fixture coverage.

## ContainerOps and UpdateFlow development candidate

Add scoped cgroup and package evidence; close fixed command adapter allowlist.

## DataOps and Fleet development candidate

Add selected offline database-copy checks and private candidate inventory.

## Native server utility replacements development candidate

Add three native diagnostic alternatives and a machine-readable replacement matrix.

## Native sampling development candidate

Add interval CPU/block counters and mount summary.

## Native filesystem capacity development candidate

Add fixed-root statvfs preview with pinned rustix and checked arithmetic.

## Native process inventory development candidate

Add bounded descriptor-relative process state aggregation.

## Descriptor-anchored private state

Harden five local state consumers; native directory locking and checked inode access.

## Bounded local agent preview

Add gc-serverd with exact request allowlist, same-UID peer checks and finite connection budget.

## Native network rate

Add bounded non-loopback interval counters and estimated transfer rates.

## TaskEngine scheduling preview

Add explicit durable recurring rule and coalesced enqueue with existing private queue recovery.

## Dual-rule scheduling and retention preparation

Support independent recurring rules and explicit private queue checkpoint without deleting jobs.

## Non-destructive queue rollover preview

Add terminal queue planning, verified archive, sealing and successor creation.

## QueueGuard lineage and recovery

Add bounded explicit lineage verification and non-overwriting interrupted successor recovery.

## Operational lineage enforcement

Require verified predecessor chains for task operations and freeze interrupted seal writes.

## Native ProofOps SHA-256

Replace external hashing subprocess with pinned RustCrypto sha2; preserve exact digest and limits.

## Native UpdateFlow

Add native package-state counters with strict bounded parsing and detected concurrent-change refusal.

## ServiceFlow cgroup evidence

Add bounded direct system.slice process presence and freezer observations.

## LogStream strict export evidence

Reject truncated or ambiguous export records and preserve unclassified priority evidence without false normal conclusions.

## Release evidence foundation

Add deterministic source dependency inventory, CycloneDX SBOM and locked cache verification in CI.

## ReleaseGuard evidence

Add same-host reproducible binary checks and explicit public dependency advisory queries.

## ReleaseGuard notices and manifest comparison

Add exact upstream notice collection, locked file-set check and strict unsigned build manifest comparison.

## Candidate evidence assessment

Add read-only qualification report with exact-revision comparisons, fresh explicit advisory evidence and fixed unresolved release gates.

## Independent SBOM schema validation

Add pinned offline CycloneDX Draft 7 validation and negative fixtures.

## Required independent SBOM schema CI

Require pinned isolated validator and official structural validation before protected Linux builds.

## Native ARM64 runtime verification

Add native hosted ARM64 build, architecture and Linux regression checks as a prerequisite of required verification.

## ARM64 release repeatability

Extend ReleaseGuard native release builds, ELF evidence and target-specific unsigned manifest comparisons to ARM64; require both architecture checks.

## Dual-target source dependency evidence

Record independent AMD64 and ARM64 Cargo release and development tree membership in schema 2 inventory and CycloneDX properties. Require graph fixtures on both native hosts.

## Pulse process resource evidence

Add bounded process resource observations with churn and partial-coverage accounting.

## Pulse normalized resource units

Add native tick/page parameters, checked aggregate RSS bytes, CPU time and one-core-equivalent estimates without altering raw counters or scope.

## StorageCore disk performance

Add anonymous bounded block-row performance observations, sharing the existing parser.

## Pulse multi-resource pressure

Add bounded PSI interval evidence and advisory co-observation accounting.

## ResourceIQ pressure advisory

Add separate rolling/short-window evidence patterns, worst-known severity and incomplete-advisory handling without automatic action.

## ResourceIQ rolling-window profile

Add separate 10/60/300-second pressure profiles with signed window differences and all eight elevation combinations; reject exact out-of-range short estimates even if rounded to 10000 bp.

## StorageCore growth report development candidate

Add read-only `storage growth`, which reports observed shared-storage change over the last interval, 24 hours and 7 days from an existing private history file.

## StorageCore tier collector development candidate

Add a configuration-driven collector for enrolled shared-storage folders, with verified drive identity, bounded private history and an optional signed status.

## Attention and restart checks development candidate

Add read-only `attention`, `service failures`, `service timers` and `host restart-check`, which name what needs action on one server.

## Automatic cleanup development candidate

Add `tools/gc_reclaim.py`: checks storage and memory on a timer and removes only rebuildable files, with isolated tests and an installer for new servers. Since 0.1.4, alert titles no longer repeat the name of the server, because Notify already shows it. Since 0.1.5, a drive at 90 percent or more may also lose Cargo build folders that a newer one beside them has replaced, after 1 day without use. Since 0.1.6, passing 90 percent starts a cleanup at the next check, even after runs that gained little. Since 0.1.7, build folders in work folders idle for 2 days may go while a drive is at 80 percent or more, instead of 7.

## Memory limits for Android emulators

Add `tools/gc_emulator.py`: each Android emulator gets its own memory limit, and a new one starts only while enough memory is free. A timer covers emulators that were started another way. See `docs/EMULATOR-LIMITS.md`.
