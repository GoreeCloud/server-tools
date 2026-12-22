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
all MIPS adapters remain separate requirements. No new dependency,
runtime service or production deployment. Existing TimeTrace state format
unchanged. ARM64/AMD64 workspace qualification is required before integration.

## Growth report: `gc-server storage growth DIR`

Reads `history.json` from an owner-private directory (mode 0700, file mode 0600)
and prints observed change as JSON. It never writes, collects, repairs or
deletes. The file format is `goreecloud.shared-storage.history.v1`, already
produced by the owner-local tier monitor, with at most 672 samples and 2 MiB.

Three windows are reported: `last_interval`, `24_hours` and `7_days`. Each
compares the latest sample with one at least that much older. If any sample in
between is unknown, more than 1800 seconds apart, or has a different total
capacity, that window reports the reason and no numbers.

| Field | Meaning |
| --- | --- |
| `space_used_change_bytes` | Change in space used on the whole filesystem |
| `tracked_tiers_change_bytes` | Part of that change inside the measured tiers |
| `outside_tracked_tiers_change_bytes` | The rest, such as folders that are not measured |
| `changed_tiers` | Only tiers that changed; the others are counted |

Exit codes: 0 for a report, including one with withheld windows; 1 for a refusal,
with a fixed error name; 2 for invalid usage. Always check `freshness`: a stale
history still produces a report.

Parsing is strict: exact fields, unique keys, whole numbers, consistent counts
and increasing timestamps. The trend stored in the file is ignored and
recomputed. Host and tier labels come from the file and are not verified
identities. This is not a forecast, quota or permission to clean up.

Test: `python3 -B tests/storage_growth.py target/debug/gc-server`. It recomputes
every window separately and runs in both CI jobs.
