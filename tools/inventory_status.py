"""Read-only freshness evaluation of explicitly enrolled inventory snapshots."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import stat

SLOTS = ("home-server", "vps-ecosystem")
MAX_BYTES = 65536

def evaluate(path, slot, now, max_age=1800):
    result = {"slot": slot, "state": "invalid", "online_attested": False}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                return result
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return result
        obj = json.loads(raw)
        if (obj["schema_version"] != 1 or obj["slot"] != slot
                or obj["scope"] != "local_root_and_memory"
                or obj["identity_attested"] is not False
                or obj["capacity_crosscheck"] not in ("matched", "not_available")):
            return result
        observed = dt.datetime.fromisoformat(obj["observed_at"])
        if observed.tzinfo is None:
            return result
        age = (now - observed).total_seconds()
        if age < -60:
            result["state"] = "clock_error"
            return result
        result["state"] = "stale" if age > max_age else "fresh"
        result["age_seconds"] = max(0, int(age))
        result["capacity_crosscheck"] = obj["capacity_crosscheck"]
        return result
    except FileNotFoundError:
        result["state"] = "missing"
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        pass
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home-server", type=Path)
    parser.add_argument("--vps-ecosystem", type=Path)
    args = parser.parse_args()
    now = dt.datetime.now(dt.timezone.utc)
    paths = (args.home_server, args.vps_ecosystem)
    rows = [evaluate(p, s, now) if p is not None else
            {"slot": s, "state": "unavailable", "online_attested": False}
            for s,p in zip(SLOTS,paths)]
    print(json.dumps({"schema_version": 1, "evaluated_at": now.isoformat(),
                      "max_age_seconds": 1800, "hosts": rows}, indent=2))
    return 0 if all(r["state"] == "fresh" and r.get("capacity_crosscheck") == "matched" for r in rows) else 1

if __name__ == "__main__":
    raise SystemExit(main())
