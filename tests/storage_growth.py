"""Independent end-to-end check of `storage growth` with synthetic private history."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
binary = str(pathlib.Path(sys.argv[1]).resolve())
HOSTS = ("host-one", "host-two")
TIERS = ("Archives", "Receipts")


def call(directory, code=0):
    r = subprocess.run([binary, "storage", "growth", str(directory)], capture_output=True, text=True, timeout=20)
    assert r.returncode == code, (r.returncode, r.stdout, r.stderr)
    return json.loads(r.stdout)


def expected(samples, seconds):
    """Recompute one window without sharing any logic with the binary."""
    last = samples[-1]
    older = [s for s in samples if last["at"] - s["at"] >= max(1, seconds)]
    if not older:
        return {"status": "insufficient_history"}
    first = older[-1]
    span = samples[samples.index(first):]
    if any(s["status"] == "unknown" for s in span):
        return {"status": "unknown_sample"}
    used = first["free"] - last["free"]
    rows = {}
    for h in last["tiers"]:
        for t in last["tiers"][h]:
            a, b = first["tiers"][h][t], last["tiers"][h][t]
            d = {k: b[k] - a[k] for k in b}
            if any(d.values()):
                rows[h, t] = (d["files"], d["dirs"], d["logical_bytes"], d["allocated_bytes"])
    inside = sum(r[3] for r in rows.values())
    return {"status": "compared", "from": first["at"], "used": used, "inside": inside, "rows": rows}


def check(report, samples):
    assert report["samples"] == len(samples) and report["last_sample_unix_seconds"] == samples[-1]["at"]
    for got, (name, seconds) in zip(report["windows"], (("last_interval", 1), ("24_hours", 86400), ("7_days", 604800)), strict=True):
        want = expected(samples, seconds)
        assert got["window"] == name and got["status"] == want["status"], (got, want)
        if want["status"] == "compared":
            rows = {(r["host"], r["tier"]): (r["files_change"], r["directories_change"], r["logical_bytes_change"], r["allocated_bytes_change"]) for r in got["changed_tiers"]}
            assert (got["from_unix_seconds"], got["space_used_change_bytes"], got["tracked_tiers_change_bytes"], got["outside_tracked_tiers_change_bytes"], rows) == (
                want["from"], want["used"], want["inside"], want["used"] - want["inside"], want["rows"]), (got, want)


def main():
    if len(sys.argv) == 3:
        directory = pathlib.Path(sys.argv[2])
        samples = json.loads((directory / "history.json").read_text())["samples"]
        report = call(directory)
        check(report, samples)
        print(json.dumps(report["windows"], indent=1))
        return
    now = int(time.time())
    samples = [{"at": now - (672 - n) * 910, "status": "observed", "total": 10**12, "free": 9 * 10**11 - n * 7919,
                "tiers": {h: {t: {"files": n % 5, "dirs": 1, "logical_bytes": n * (i + 1), "allocated_bytes": n * 4096 * i}
                              for i, t in enumerate(TIERS)} for h in HOSTS}} for n in range(1, 673)]
    for s in samples:
        s["entries"] = sum(m["files"] + m["dirs"] for h in s["tiers"].values() for m in h.values())
    with tempfile.TemporaryDirectory(prefix="gc-storage-growth-") as d:
        p = pathlib.Path(d).resolve()
        f = p / "history.json"

        def write(rows, **extra):
            f.write_text(json.dumps({"schema": "goreecloud.shared-storage.history.v1", "samples": rows, "trend": {"status": "x"}, **extra}))
            f.chmod(0o600)
        write(samples)
        before = (f.read_bytes(), f.stat().st_mtime_ns, sorted(os.listdir(p)))
        report = call(p)
        check(report, samples)
        assert report["freshness"] == "observed" and all(w["status"] == "compared" for w in report["windows"])
        assert report["forecast"] is False and report["pool_identity_verified"] is False
        assert (f.read_bytes(), f.stat().st_mtime_ns, sorted(os.listdir(p))) == before, "read-only command changed state"
        gap = [*samples[:-3], {"at": samples[-3]["at"], "status": "unknown"}, *samples[-2:]]
        write(gap)
        check(call(p), gap)
        write(samples, surprise=1)
        assert call(p, 1)["error"] == "invalid_storage_history"
        f.write_text(" " * (2 * 1024 * 1024 + 1))
        assert call(p, 1)["error"] == "storage_history_too_large"
        write(samples)
        f.chmod(0o644)
        assert call(p, 1)["error"] == "unsafe_queue_file"
        f.chmod(0o600)
        f.rename(p / "real")
        f.symlink_to(p / "real")
        call(p, 1)
        f.unlink()
        call(p, 1)
        p.chmod(0o755)
        assert call(p, 1)["error"] == "private_queue_mode_required"
        p.chmod(0o700)
    print("Storage growth windows, independent recomputation, read-only and refusal tests passed")


main()
