#!/usr/bin/env python3
"""Owner-local Server Tools/UCLI inventory snapshot; no network or enrollment."""
import argparse
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

def command(executable, *args):
    if not Path(executable).is_absolute():
        raise ValueError("absolute executable required")
    # Reviewed, trusted local binaries only. No user-controlled command arguments.
    result = subprocess.run([executable, *args], check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=15,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                                 "HOME": str(Path.home())})
    if len(result.stdout) > 65536:
        raise ValueError("oversize result")
    return json.loads(result.stdout)

def integer(obj, key):
    value = obj[key]
    if type(value) is not int or not 0 <= value <= 2**63-1:
        raise ValueError("invalid counter")
    return value

def token(obj, key):
    value = obj[key]
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.+~-]{1,128}", value):
        raise ValueError("invalid platform field")
    return value

def collect(server, ucli, slot, read=command):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", slot):
        raise ValueError("invalid authorized slot")
    host = read(server, "host", "snapshot")
    disk = read(server, "storage", "native")
    sys = read(ucli, "system", "info")
    mem = read(ucli, "system", "memory")
    udisk = read(ucli, "system", "disk", "/")
    if host.get("schema") != 1 or host.get("identity_included") is not False or disk.get("schema") != 1:
        raise ValueError("unsupported server evidence")
    total = integer(mem, "MemTotal_bytes")
    available = integer(mem, "MemAvailable_bytes")
    swap = integer(mem, "SwapTotal_bytes")
    swap_free = integer(mem, "SwapFree_bytes")
    native_total = integer(host, "memory_total_kib") * 1024
    native_available = integer(host, "memory_available_kib") * 1024
    capacity = integer(disk, "total_bytes")
    used = integer(disk, "used_bytes")
    free = integer(disk, "available_bytes")
    reserved = integer(disk, "free_not_available_bytes")
    cpus = integer(sys, "logical_cpus")
    if (not total or not capacity or not cpus or total != native_total
            or available > total or native_available > total or swap_free > swap
            or capacity != integer(udisk, "total_bytes") or used + free + reserved != capacity
            or used + free == 0):
        raise ValueError("inconsistent resource evidence")
    # Usage and available RAM can change between independent observations.
    # Only stable capacity is cross-checked; do not claim identical live counters.
    return {"schema_version": 1, "slot": slot,
            "observed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "platform": {key: token(sys, key) for key in ("os", "release", "architecture")},
            "logical_cpus": cpus, "memory_total_bytes": total,
            "memory_available_bytes": available, "swap_total_bytes": swap,
            "swap_free_bytes": swap_free, "root_total_bytes": capacity,
            "root_used_bytes": used, "root_available_bytes": free,
            "root_use_percent": (100 * used + used + free - 1) // (used + free),
            "capacity_crosscheck": "matched", "scope": "local_root_and_memory",
            "identity_attested": False}

def collect_ucli(ucli, slot, read=command):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", slot):
        raise ValueError("invalid authorized slot")
    sys = read(ucli, "system", "info")
    mem = read(ucli, "system", "memory")
    disk = read(ucli, "system", "disk", "/")
    total = integer(mem, "MemTotal_bytes")
    available = integer(mem, "MemAvailable_bytes")
    swap = integer(mem, "SwapTotal_bytes")
    swap_free = integer(mem, "SwapFree_bytes")
    capacity = integer(disk, "total_bytes")
    used = integer(disk, "used_bytes")
    free = integer(disk, "free_bytes")
    cpus = integer(sys, "logical_cpus")
    if (not total or not capacity or not cpus or available > total
            or swap_free > swap or used + free > capacity or used + free == 0):
        raise ValueError("inconsistent resource evidence")
    return {"schema_version": 1, "slot": slot,
            "observed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "platform": {key: token(sys, key) for key in ("os", "release", "architecture")},
            "logical_cpus": cpus, "memory_total_bytes": total,
            "memory_available_bytes": available, "swap_total_bytes": swap,
            "swap_free_bytes": swap_free, "root_total_bytes": capacity,
            "root_used_bytes": used, "root_available_bytes": free,
            "root_use_percent": (100 * used + used + free - 1) // (used + free),
            "capacity_crosscheck": "not_available", "scope": "local_root_and_memory",
            "identity_attested": False}

def refresh(directory, server, ucli, slot, read=command):
    directory = Path(directory)
    if not directory.is_absolute() or directory.resolve() != directory:
        raise ValueError("canonical absolute state directory required")
    info = directory.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("owner-private state directory required")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        target = directory / "current.json"
        if target.is_symlink():
            raise ValueError("symlink refused")
        if target.exists():
            prev = target.stat()
            if not stat.S_ISREG(prev.st_mode) or prev.st_uid != os.getuid() or stat.S_IMODE(prev.st_mode) != 0o600 or prev.st_nlink != 1:
                raise ValueError("unsafe prior state")
            with target.open("rb") as stream:
                old = json.loads(stream.read(65537))
            if old.get("schema_version") != 1 or old.get("slot") != slot:
                raise ValueError("prior state belongs to another slot")
        data = collect(server, ucli, slot, read) if server is not None else collect_ucli(ucli, slot, read)
        payload = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(dir=directory, prefix=".inventory-", delete=False) as stream:
                tmp = Path(stream.name)
                os.fchmod(stream.fileno(), 0o600)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, target)
            os.fsync(fd)
            if target.read_bytes() != payload:
                raise OSError("readback mismatch")
        finally:
            if tmp is not None and tmp.exists():
                tmp.unlink()
        return data
    finally:
        os.close(fd)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--server")
    mode.add_argument("--ucli-only", action="store_true")
    parser.add_argument("--ucli", required=True)
    parser.add_argument("--slot", required=True)
    parser.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    try:
        refresh(args.state_dir, args.server, args.ucli, args.slot)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        parser.exit(1, "inventory refresh failed; inspect private state before retry\n")
    print("inventory refreshed and read back")
if __name__ == "__main__":
    main()
