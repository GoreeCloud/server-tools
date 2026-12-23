#!/usr/bin/env python3
"""Bounded metadata observation of enrolled shared-storage folders.

Counts files, folders and sizes only. Never reads file contents, reports file
names, follows links, or changes anything it measures. Every host-specific
value comes from a private configuration file. Standalone, so that it can run
with `python3 -I`.
"""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

CONFIG_SCHEMA = "goreecloud.server-tools.storage-tiers-config.v1"
REPORT_SCHEMA = "goreecloud.shared-storage.tiers.v1"
HISTORY_SCHEMA = "goreecloud.shared-storage.history.v1"
STATUS_SCHEMA = "goreecloud.storage-status.v1"
OTHER = "Other-host-artifacts"
METRICS = ("files", "dirs", "logical_bytes", "allocated_bytes")
MAX_ENTRIES = 20000
MAX_DEPTH = 24
MAX_SECONDS = 15
HISTORY_LIMIT = 672
HISTORY_BYTES = 2 * 1024 * 1024
MAX_GAP = 1800
STATUS_SIZE = 1024
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
REQUIRED_OPTIONS = {"rw", "nodev", "nosuid", "noexec"}
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
FOLDER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


class Refusal(Exception):
    """A fixed reason code. Never carries a path, name or identifier."""


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


# --- private files ---------------------------------------------------------

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_key")
        result[key] = value
    return result


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def private_directory(path):
    s = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700, "private_directory")


def load_private(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o600
                and s.st_nlink == 1 and 0 < s.st_size <= limit, "private_file")
        data = f.read(limit + 1)
        require(len(data) == s.st_size and identity(s) == identity(os.fstat(fd)), "private_file_changed")
    try:
        return json.loads(data, object_pairs_hook=unique)
    except ValueError:
        raise Refusal("invalid_json") from None


def save_private(directory, name, value, limit):
    data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(len(data) <= limit, "output_too_large")
    fd, temporary = tempfile.mkstemp(prefix=".storage-tiers-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, directory / name)
        parent = os.open(directory, DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


# --- configuration ---------------------------------------------------------

def load_config(path):
    path = Path(path)
    require(path.is_absolute(), "config_path")
    try:
        c = load_private(path, 16384)
    except OSError:
        raise Refusal("config_unavailable") from None
    require(type(c) is dict and set(c) == {"schema", "mount", "uuid", "root", "hosts", "tiers", "state", "publish"}
            and c["schema"] == CONFIG_SCHEMA, "config_fields")
    for key in ("mount", "state"):
        require(type(c[key]) is str and Path(c[key]).is_absolute() and ".." not in Path(c[key]).parts, "config_path")
    require(c["mount"] != "/" and type(c["uuid"]) is str and UUID.fullmatch(c["uuid"]), "config_drive")

    def names(key, pattern, most):
        value = c[key]
        require(type(value) is list and 1 <= len(value) <= most and len(set(map(str, value))) == len(value)
                and all(type(v) is str and pattern.fullmatch(v) for v in value), "config_" + key)
    names("root", FOLDER, 8)
    names("hosts", LABEL, 8)
    names("tiers", LABEL, 8)
    require(OTHER not in c["tiers"], "config_tiers")
    p = c["publish"]
    if p is not None:
        require(type(p) is dict and set(p) == {"host", "tier", "file", "key", "issuer", "audience"}
                and p["host"] in c["hosts"] and p["tier"] in c["tiers"]
                and all(type(p[k]) is str and LABEL.fullmatch(p[k]) for k in ("file", "issuer", "audience"))
                and type(p["key"]) is str and Path(p["key"]).is_absolute(), "config_publish")
    return c


# --- drive admission -------------------------------------------------------

def command(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=8, env=ENV, check=False)


def mounts(option, value):
    r = command(["/usr/bin/findmnt", "-J", option, str(value), "-o", "SOURCE,TARGET,FSTYPE,OPTIONS,FSROOT"])
    if r.returncode == 1:
        return []
    require(r.returncode == 0, "mount_inspection")
    rows = json.loads(r.stdout)["filesystems"]
    require(type(rows) is list, "mount_inspection")
    return rows


def block_device(uuid):
    device = (Path("/dev/disk/by-uuid") / uuid).resolve(strict=True)
    require(stat.S_ISBLK(device.stat().st_mode), "drive_identity")
    r = command(["/usr/bin/lsblk", "-dn", "-o", "UUID,FSTYPE", "--", str(device)])
    require(r.returncode == 0 and r.stdout.split() == [uuid, "ext4"], "drive_identity")
    return device


def no_nested_mounts(root, text):
    for line in text.splitlines():
        target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4])
        require(target != root and not target.startswith(root + "/"), "nested_mount")


def admit(c):
    """Return the drive's device number, or refuse. Never mounts anything."""
    try:
        mount = Path(c["mount"])
        device = block_device(c["uuid"])
        here, everywhere = mounts("-M", mount), mounts("-S", device)
        require(len(here) == 1 and here == everywhere, "mount_identity")
        row = here[0]
        require(row["source"] == str(device) and row["target"] == str(mount) and row["fsroot"] == "/"
                and row["fstype"] == "ext4", "mount_identity")
        require(REQUIRED_OPTIONS <= set(row["options"].split(",")), "mount_options")
        private_directory(mount)
        s = mount.stat()
        require(s.st_dev != os.stat("/").st_dev, "mount_identity")
        no_nested_mounts(str(mount.joinpath(*c["root"])), Path("/proc/self/mountinfo").read_text())
        return s.st_dev
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise Refusal("drive_unavailable") from None


# --- measurement -----------------------------------------------------------

def safe(s, device):
    require(s.st_dev == device and s.st_uid == os.getuid() and s.st_gid == os.getgid()
            and not s.st_mode & 0o077, "identity_or_permissions")


def descend(fd, name, device):
    """Open a checked child folder and close its parent, even on refusal."""
    try:
        child = os.open(name, DIRECTORY, dir_fd=fd)
    finally:
        os.close(fd)
    try:
        safe(os.fstat(child), device)
    except BaseException:
        os.close(child)
        raise
    return child


def open_root(c, device, extra=()):
    fd = os.open(c["mount"], DIRECTORY)
    if os.fstat(fd).st_dev != device:
        os.close(fd)
        raise Refusal("mount_changed")
    for name in (*c["root"], *extra):
        fd = descend(fd, name, device)
    return fd


def walk(parent, name, device, context, totals, depth):
    require(time.monotonic() < context["deadline"], "time_limit")
    context["count"] += 1
    require(context["count"] <= context["limit"] and depth <= MAX_DEPTH, "inventory_limit")
    s = os.stat(name, dir_fd=parent, follow_symlinks=False)
    folder = stat.S_ISDIR(s.st_mode)
    require(folder or stat.S_ISREG(s.st_mode), "unsupported_entry")
    safe(s, device)
    require(folder or s.st_nlink == 1, "hardlink")
    require(s.st_ino not in context["seen"], "duplicate_inode")
    context["seen"].add(s.st_ino)
    totals["allocated_bytes"] += s.st_blocks * 512
    if not folder:
        totals["files"] += 1
        totals["logical_bytes"] += s.st_size
        require(identity(s) == identity(os.stat(name, dir_fd=parent, follow_symlinks=False)), "inventory_drift")
        return
    totals["dirs"] += 1
    fd = os.open(name, DIRECTORY, dir_fd=parent)
    try:
        require(identity(s) == identity(os.fstat(fd)), "inventory_drift")
        with os.scandir(fd) as entries:
            for entry in entries:
                walk(fd, entry.name, device, context, totals, depth + 1)
        require(identity(s) == identity(os.fstat(fd))
                == identity(os.stat(name, dir_fd=parent, follow_symlinks=False)), "inventory_drift")
    finally:
        os.close(fd)


def collect(fd, device, hosts, tiers, limit=MAX_ENTRIES):
    context = {"count": 0, "limit": limit, "seen": set(), "deadline": time.monotonic() + MAX_SECONDS}
    base = os.fstat(fd)
    safe(base, device)
    result = {}
    for host in hosts:
        s = os.stat(host, dir_fd=fd, follow_symlinks=False)
        safe(s, device)
        require(stat.S_ISDIR(s.st_mode), "host_scope")
        d = os.open(host, DIRECTORY, dir_fd=fd)
        try:
            require(identity(s) == identity(os.fstat(d)), "inventory_drift")
            totals = {k: dict.fromkeys(METRICS, 0) for k in (*tiers, OTHER)}
            present = set()
            with os.scandir(d) as entries:
                for entry in entries:
                    tier = entry.name if entry.name in tiers else OTHER
                    if tier != OTHER:
                        require(entry.is_dir(follow_symlinks=False), "tier_not_directory")
                        present.add(tier)
                    walk(d, entry.name, device, context, totals[tier], 1)
            require(present == set(tiers), "missing_tier")
            require(identity(s) == identity(os.fstat(d))
                    == identity(os.stat(host, dir_fd=fd, follow_symlinks=False)), "inventory_drift")
            result[host] = totals
        finally:
            os.close(d)
    require(identity(base) == identity(os.fstat(fd)), "inventory_drift")
    return result, context["count"]


def observe(c):
    device = admit(c)
    fd = open_root(c, device)
    try:
        data, count = collect(fd, device, c["hosts"], c["tiers"])
        require(admit(c) == device == os.fstat(fd).st_dev, "mount_changed")
        v = os.fstatvfs(fd)
        return {"status": "observed", "tiers": data, "entries": count,
                "volume_total_bytes": v.f_blocks * v.f_frsize, "volume_available_bytes": v.f_bavail * v.f_frsize}
    finally:
        os.close(fd)


# --- history ---------------------------------------------------------------

def count(value):
    return type(value) is int and 0 <= value <= 2**63 - 1


def history_sample(r, hosts, tiers):
    require(r.get("schema") == REPORT_SCHEMA and r.get("snapshot_only") is True
            and r.get("atomic_inventory") is False, "history_sample")
    at, started, status = r.get("observed_at"), r.get("started_at"), r.get("status")
    require(count(at) and count(started) and 0 < started <= at and at - started <= 60, "history_time")
    require(status in ("observed", "unknown"), "history_sample")
    if status == "unknown":
        return {"at": at, "status": status}
    x = {"at": at, "status": status, "total": r.get("volume_total_bytes"), "free": r.get("volume_available_bytes"),
         "entries": r.get("entries"), "tiers": r.get("tiers")}
    return check_sample(x, hosts, tiers)


def check_sample(x, hosts, tiers):
    require(type(x) is dict and count(x.get("at")) and x["at"] > 0, "history_sample")
    if x.get("status") == "unknown":
        require(set(x) == {"at", "status"}, "history_sample")
        return x
    require(x.get("status") == "observed" and set(x) == {"at", "status", "total", "free", "entries", "tiers"}
            and count(x["total"]) and x["total"] > 0 and count(x["free"]) and x["free"] <= x["total"]
            and count(x["entries"]) and x["entries"] <= MAX_ENTRIES, "history_sample")
    require(type(x["tiers"]) is dict and set(x["tiers"]) == set(hosts), "history_scope")
    entries = 0
    for groups in x["tiers"].values():
        require(type(groups) is dict and set(groups) == {*tiers, OTHER}, "history_scope")
        for m in groups.values():
            require(type(m) is dict and set(m) == set(METRICS) and all(map(count, m.values())), "history_sample")
            entries += m["files"] + m["dirs"]
    require(entries == x["entries"], "history_count")
    return x


def advance(old, new, hosts, tiers, limit=HISTORY_LIMIT):
    require(type(old) is list and len(old) <= HISTORY_LIMIT, "history_limit")
    previous = 0
    for sample in old:
        check_sample(sample, hosts, tiers)
        require(sample["at"] > previous, "history_order")
        previous = sample["at"]
    check_sample(new, hosts, tiers)
    if old:
        require(new["at"] >= previous, "history_clock_rollback")
        if new["at"] == previous:
            require(old[-1] == new, "history_conflict")
            return old[-limit:]
    return (old + [new])[-limit:]


def trend(samples):
    if len(samples) < 2:
        return {"status": "insufficient_samples"}
    a, b = samples[-2:]
    if a["status"] != "observed" or b["status"] != "observed":
        return {"status": "observation_gap"}
    if a["total"] != b["total"]:
        return {"status": "capacity_changed"}
    if b["at"] - a["at"] > MAX_GAP:
        return {"status": "observation_gap"}
    delta = {h: {t: {m: b["tiers"][h][t][m] - a["tiers"][h][t][m] for m in ("logical_bytes", "allocated_bytes")}
                 for t in b["tiers"][h]} for h in b["tiers"]}
    return {"status": "comparison_only", "from": a["at"], "to": b["at"], "elapsed_seconds": b["at"] - a["at"],
            "volume_available_delta_bytes": b["free"] - a["free"], "tiers": delta}


def save_history(state, report, hosts, tiers):
    new = history_sample(report, hosts, tiers)
    try:
        old = load_private(state / "history.json", HISTORY_BYTES)
    except FileNotFoundError:
        samples = []
    else:
        require(type(old) is dict and set(old) == {"schema", "samples", "trend"}
                and old["schema"] == HISTORY_SCHEMA and type(old["samples"]) is list, "history_schema")
        samples = old["samples"]
    # advance() checks every earlier sample before the stored trend is recomputed.
    samples, before = advance(samples, new, hosts, tiers), samples
    if before:
        require(old["trend"] == trend(before), "history_trend")
    result = {"schema": HISTORY_SCHEMA, "samples": samples, "trend": trend(samples)}
    save_private(state, "history.json", result, HISTORY_BYTES)
    return result


# --- signed status ---------------------------------------------------------

def root_percent():
    v = os.statvfs("/")
    used, free = v.f_blocks - v.f_bfree, v.f_bavail
    require(used >= 0 and free >= 0 and used + free > 0, "root_capacity")
    return (100 * used + used + free - 1) // (used + free)


def status_payload(c, report, history_ok, percent):
    good = report["status"] == "observed" and history_ok
    return {"schema": STATUS_SCHEMA, "issuer": c["publish"]["issuer"], "audience": c["publish"]["audience"],
            "at": report["observed_at"], "tier_status": "observed" if good else "unknown", "root_df_percent": percent}


def signed_status(payload, key, scratch):
    """Sign with the existing Ed25519 key; OpenSSL reads it, not this process."""
    s = Path(key).lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o600
            and s.st_nlink == 1, "signing_key")
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    with tempfile.TemporaryDirectory(prefix=".sign-", dir=scratch) as d:
        message = Path(d) / "payload"
        message.write_bytes(body)
        r = subprocess.run(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(message)],
                           capture_output=True, timeout=5, env=ENV, check=False)
    require(r.returncode == 0 and len(r.stdout) == 64, "signature")
    envelope = json.dumps({"payload": base64.b64encode(body).decode(), "signature": base64.b64encode(r.stdout).decode()},
                          sort_keys=True, separators=(",", ":")).encode("ascii")
    # Constant size: a gateway that caches file sizes would truncate the first
    # read after a status change. The padding is outside the signed payload.
    require(len(envelope) < STATUS_SIZE, "status_size")
    return envelope.ljust(STATUS_SIZE - 1) + b"\n"


def publish(c, state, report, history_ok):
    p = c["publish"]
    device = admit(c)
    payload = status_payload(c, report, history_ok, root_percent())
    require(abs(int(time.time()) - payload["at"]) <= 60, "status_time")
    data = signed_status(payload, p["key"], state)
    fd = open_root(c, device, (p["host"], p["tier"]))
    try:
        try:
            old = os.stat(p["file"], dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISREG(old.st_mode) and old.st_nlink == 1 and old.st_size <= 2048, "status_destination")
            safe(old, device)
        except FileNotFoundError:
            pass
        temporary = ".gc-status-" + secrets.token_hex(12)
        out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            with os.fdopen(out, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            require(admit(c) == device == os.fstat(fd).st_dev, "mount_changed")
            os.replace(temporary, p["file"], src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
            with os.fdopen(os.open(p["file"], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb") as f:
                require(f.read(STATUS_SIZE + 1) == data, "status_readback")
        finally:
            try:
                os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:
                pass
    finally:
        os.close(fd)
    return payload["tier_status"]


# --- entry point -----------------------------------------------------------

def reason(error):
    return str(error) if isinstance(error, Refusal) else "unexpected_failure"


def run(c, send):
    state = Path(c["state"])
    private_directory(state)
    lock = os.open(state / "observe.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        s = os.fstat(lock)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o600
                and s.st_nlink == 1, "private_file")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Refusal("already_running") from None
        started = int(time.time())
        try:
            report = observe(c)
        except Exception as error:
            report = {"status": "unknown", "reason": reason(error)}
        report.update(schema=REPORT_SCHEMA, started_at=started, observed_at=int(time.time()), snapshot_only=True,
                      atomic_inventory=False, scope="authorized-host-namespaces-only")
        save_private(state, "latest.json", report, 65536)
        print("Tier observation:", report["status"], report.get("reason", ""), flush=True)
        history_ok = False
        try:
            history = save_history(state, report, c["hosts"], c["tiers"])
            history_ok = True
            print("Tier history:", len(history["samples"]), history["trend"]["status"], flush=True)
        except Exception as error:
            print("Tier history: unknown;", reason(error), file=sys.stderr, flush=True)
        if send and c["publish"] is not None:
            try:
                print("Signed scoped storage status published:", publish(c, state, report, history_ok), flush=True)
            except Exception as error:
                print("Signed scoped status unavailable:", reason(error), file=sys.stderr, flush=True)
                return 1
        return 0 if report["status"] == "observed" and history_ok else 1
    finally:
        os.close(lock)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--config", required=True, help="absolute path to the private configuration")
    p.add_argument("--no-publish", action="store_true", help="measure and record only; send no signed status")
    p.add_argument("--check-config", action="store_true", help="validate the configuration and drive, then stop")
    a = p.parse_args()
    os.umask(0o077)
    try:
        require(os.getuid() != 0 and os.getuid() == os.geteuid(), "owner_only")
        c = load_config(a.config)
        if a.check_config:
            admit(c)
            print("configuration valid; enrolled drive verified")
            return 0
        return run(c, not a.no_publish)
    except (Refusal, OSError) as error:
        print("storage tier observation refused:", reason(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
