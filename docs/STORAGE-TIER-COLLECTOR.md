# Storage tier collector

`tools/storage_tiers.py` measures enrolled folders on one enrolled ext4 drive and records private growth history. `gc-server storage growth DIR` reads that history. Development preview.

It counts files, folders and sizes. It does not read file contents, report file names, follow links, mount drives, or change anything it measures. One run covers at most 20,000 entries and 15 seconds.

## Configuration

All host-specific values belong in a private JSON file (mode 0600), never in this repository. There are no defaults, so a missing or incomplete file stops the run.

```json
{
  "schema": "goreecloud.server-tools.storage-tiers-config.v1",
  "mount": "/absolute/mount/point",
  "uuid": "00000000-0000-0000-0000-000000000000",
  "root": ["Shared Files", "Servers"],
  "hosts": ["server-one", "server-two"],
  "tiers": ["Archives", "Receipts"],
  "state": "/absolute/private/state",
  "publish": {
    "host": "server-two",
    "tier": "Receipts",
    "file": "storage-status.json",
    "key": "/absolute/private/signing-key.pem",
    "issuer": "example-observer",
    "audience": "example-monitor"
  }
}
```

- `root` lists the folders between the mount point and the host folders.
- Every host folder must contain every tier. Anything else in a host folder is counted as `Other-host-artifacts`.
- `state` must already exist with mode 0700.
- Set `publish` to `null` to send no signed status.

## Use

```sh
python3 -I -B tools/storage_tiers.py --config /absolute/config.json --check-config
python3 -I -B tools/storage_tiers.py --config /absolute/config.json --no-publish
python3 -I -B tools/storage_tiers.py --config /absolute/config.json
```

Exit 0 means the drive was measured, the history was saved, and the status was published if configured. Exit 1 means something was refused or unknown; a fixed reason code is printed without paths or names. Exit 2 is invalid usage.

## Safety

- The drive must match its enrolled UUID, be ext4, be mounted once at the expected place, and use `rw,nodev,nosuid,noexec`. This is checked before and after measuring and again before publishing.
- Links, special files, hard links, nested mounts, other owners, loose permissions and files that change during the run are refused. The sample is then recorded as `unknown`, not guessed.
- Results are metadata observations, not an atomic snapshot, quota or permission to clean up.
- History holds at most 672 samples. Reordered, conflicting, damaged or altered history is refused and left unchanged.
- The status is signed by OpenSSL with an existing Ed25519 key. It holds only a time, `observed` or `unknown`, and the root filesystem percentage.
- The status file is always 1024 bytes. A gateway that caches file sizes could otherwise cut off the first read after a change. The padding is outside the signed content.

The same user account is trusted. A UUID identifies a filesystem, not trusted hardware, and the clock is not verified.

## Test

`python3 -B tests/storage_tiers.py target/debug/gc-server` uses synthetic folders and runs in both CI jobs. A real drive, scheduling and replacing an existing collector need separate acceptance.
