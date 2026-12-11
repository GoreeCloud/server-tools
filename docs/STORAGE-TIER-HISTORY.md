# StorageCore / TimeTrace tier comparison foundation

Development-only typed in-memory model in `history::storage_tiers` for issue #48.
A caller explicitly enrolls one opaque physical-pool identity and an ordered
set of up to 64 nonzero tier identities. Samples contain only aggregate
numeric metadata or explicit unknown status. Exact pool and tier scope,
nonzero time, capacity bounds, monotonic sample ordering, identical duplicate
suppression and conflicting timestamp refusal are enforced. History retains
at most 672 observations; identical repeats do not consume another slot.
Comparison uses signed i128 differences across consecutive observed samples
only, withholding comparisons across unknown samples, changed total capacity
or gaps greater than 1800 seconds. Freshness assessment distinguishes absent,
future, stale (>1200 seconds), unknown and observed samples. No file names,
contents, or credentials enter the model.

This is not a physical pool resolver, authenticated ingestion, persistent
TimeTrace store, cross-pool allocator, quota, forecast, or execution authority.
Opaque identities and supplied measurements require independent verification.
Reported allocated bytes are not proof of unique physical allocation.
Persistence, descriptor-anchored collection, validated serialization, trust
and clock authority, replay protection, notification integration, policy and
all MIPS adapters remain separate requirements. No new CLI command, dependency,
runtime service or production deployment. Existing TimeTrace state format
unchanged. ARM64/AMD64 workspace qualification is required before integration.
