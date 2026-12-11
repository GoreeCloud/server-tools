# Candidate qualification assessment (alpha)

Run from a trusted clean checkout after locked dependency fetch:

    python3 -B tools/candidate_evidence.py
    python3 -B tools/candidate_evidence.py --builds FIRST SECOND --query-public-versions

Read-only report; exit 1 means assessed but blocked, exit 2 unavailable/dirty checkout. Never returns release authorization or success exit 0. Local source/cache and notice checks reused. Optional unsigned build manifests must match exact checkout commit, lock digest and commit epoch; equality is not proof of independent origin. Explicit OSV query sends public locked package names and versions only; validates complete unique set, matching lock, counts/status and observed time within preceding 24 hours, no future times. Host clock trusted; no authenticated advisory receipt or full audit. No arbitrary externally supplied advisory record accepted by CLI. No upload, key generation, signing, deployment, release tag or register designation. Fixed unresolved gates deliberately require code review and independently qualified evidence before any future promotion implementation; no override flags. Includes approved service identity asset, MIPS, ARM64, containment, signed provenance, complete security and license review, SBOM schema validation, recovery/cutover and authoritative Candidate designation. Separate approval and deployment controls remain mandatory even after qualification. Existing alpha status unchanged. CI runs denial fixtures, not online query or a promotion action.

Optional --schema-dir PATH runs the independent pinned official CycloneDX Draft 7 structural validation in-process; only a successful local validation with verified source inventory clears the structural schema blocker for that assessment. Missing validator or invalid schema retains the blocker. Optional format annotations and semantic completeness are not checked; no authorization path. See SBOM-SCHEMA.md.
