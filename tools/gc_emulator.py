#!/usr/bin/python3 -I
"""gc-emulator: give every Android emulator on a GoreeCloud server its own memory limit, so one cannot take others down.

    gc-emulator start AVD --port PORT [--memory MB] [-- EMULATOR OPTIONS]
    gc-emulator protect      put emulators that were started another way into their own limited group
    gc-emulator list
    gc-emulator stop PORT    only an emulator that `start` started

`start` refuses while the server has too little free memory. Past its limit, only that emulator ends.
It never ends an emulator by itself, and never touches one of another account.
"""
import argparse, fcntl, json, os, re, socket, subprocess, sys

VERSION = "0.1.1"
MB = 1024 * 1024
PROC = "/proc"
GUEST = 2048        # Android's own default here
NEEDS = 1536        # usual need besides the phone's memory: one with 2048 MB was measured at about 3500
SPARE = 1024        # room above that before the limit, so a healthy emulator never meets it
RESERVE = 1536      # stays free for the server itself
SWAP = 512
PREFIX = "gc-emulator-"


def run(*command):
    return subprocess.run(command, text=True, capture_output=True, timeout=30, check=False)


def read(*parts):
    try:
        with open(os.path.join(PROC, *map(str, parts)), encoding="utf-8", errors="replace") as f: return f.read()
    except OSError: return ""


def limit(guest): return guest + NEEDS + SPARE


def available():
    found = re.search(r"^MemAvailable:\s+(\d+) kB", read("meminfo"), re.M)
    if not found: raise SystemExit("gc-emulator: the free memory is unknown, so nothing was started.")
    return int(found.group(1)) // 1024


def emulators():
    """Every emulator of this account, from what really runs."""
    found = []
    for pid in filter(str.isdigit, os.listdir(PROC)):
        try:
            if os.stat(os.path.join(PROC, pid)).st_uid != os.getuid(): continue
        except OSError: continue
        words = read(pid, "cmdline").split("\0")
        if not os.path.basename(words[0]).startswith("qemu-system-") or "-avd" not in words[:-1]: continue
        def option(name, default=None):
            return words[words.index(name) + 1] if name in words[:-1] and words.index(name) + 1 < len(words) else default
        guest, rss = option("-memory", ""), re.search(r"^VmRSS:\s+(\d+) kB", read(pid, "status"), re.M)
        group = read(pid, "cgroup").strip().rsplit("/", 1)[-1]
        found.append({"pid": int(pid), "avd": option("-avd"), "port": option("-port"), "memory_mb": int(guest) if guest.isdigit() else GUEST,
                      "in_use_mb": int(rss.group(1)) // 1024 if rss else 0, "group": group, "limited": bool(re.fullmatch(PREFIX + r"(\d+\.service|pid-\d+\.scope)", group))})
    return sorted(found, key=lambda e: e["pid"])


def family(pid):
    """The emulator and everything it started."""
    tree, parents = [pid], {}
    for p in filter(str.isdigit, os.listdir(PROC)):
        parent = re.search(r"^PPid:\s+(\d+)", read(p, "status"), re.M)
        if parent: parents.setdefault(int(parent.group(1)), []).append(int(p))
    for p in tree: tree.extend(c for c in parents.get(p, []) if c not in tree)
    return tree


def room(guest):
    """Free memory after everything that already runs has taken what it may still take."""
    promised = sum(max(0, e["memory_mb"] + NEEDS - e["in_use_mb"]) for e in emulators())
    return available() - promised - guest - NEEDS - RESERVE


def start(a):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", a.avd): raise SystemExit("gc-emulator: that is not a valid emulator name.")
    if a.port % 2 or not 5554 <= a.port <= 5682: raise SystemExit("gc-emulator: the port must be even, from 5554 to 5682.")
    if not 512 <= a.memory <= 8192: raise SystemExit("gc-emulator: the memory must be from 512 to 8192 MB.")
    if any(o in ("-avd", "-port", "-ports", "-memory") for o in a.options): raise SystemExit("gc-emulator: name, port and memory have their own options.")
    program = os.path.join(os.environ.get("ANDROID_HOME") or os.path.expanduser("~/Android/Sdk"), "emulator", "emulator")
    if not os.access(program, os.X_OK): raise SystemExit("gc-emulator: the Android emulator is not installed.")
    folder = os.environ.get("XDG_RUNTIME_DIR") or os.path.expanduser("~/.cache")
    with open(os.path.join(folder, "gc-emulator.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", a.port)) == 0: raise SystemExit(f"gc-emulator: port {a.port} is in use.")
        short = -room(a.memory)
        if short > 0: raise SystemExit(f"gc-emulator: not started. {short} MB more free memory is needed, so that the server stays safe. Stop another emulator first, or try later.")
        keep = [f"--setenv={k}={os.environ[k]}" for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_AVD_HOME", "ANDROID_USER_HOME", "ANDROID_EMULATOR_HOME", "HOME", "PATH") if k in os.environ]
        done = run("systemd-run", "--user", "--collect", "--quiet", f"--unit={PREFIX}{a.port}", f"--description=Android emulator {a.avd}", "-p", f"MemoryMax={limit(a.memory)}M",
                   "-p", f"MemorySwapMax={SWAP}M", "-p", "OOMScoreAdjust=900", "-p", "OOMPolicy=stop", "-p", "Nice=5", *keep,
                   program, "-avd", a.avd, "-port", str(a.port), "-memory", str(a.memory), *a.options)
    if done.returncode: raise SystemExit("gc-emulator: not started. " + done.stderr.strip()[:300])
    print(f"Started {a.avd} on port {a.port}, with at most {limit(a.memory)} MB. Messages: journalctl --user -u {PREFIX}{a.port}")


def protect(a):
    failed = 0
    for e in emulators():
        if e["limited"]: continue
        pids = family(e["pid"])
        size = limit(max(e["memory_mb"], e["in_use_mb"]))
        done = run("busctl", "--user", "--quiet", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit",
                   "ssa(sv)a(sa(sv))", f"{PREFIX}pid-{e['pid']}.scope", "fail", "5", "PIDs", "au", str(len(pids)), *map(str, pids), "MemoryMax", "t", str(size * MB),
                   "MemorySwapMax", "t", str(SWAP * MB), "OOMPolicy", "s", "stop", "Description", "s", f"Android emulator {e['avd']}", "0")
        if done.returncode:
            failed += 1
            print(f"Not protected: {e['avd']}. {done.stderr.strip()[:200]}", file=sys.stderr)
            continue
        for p in pids:
            try:
                with open(os.path.join(PROC, str(p), "oom_score_adj"), "w") as f: f.write("900")
            except OSError: pass
        print(f"Protected {e['avd']} (process {e['pid']}), with at most {size} MB.")
    return 1 if failed else 0


def stop(a):
    if run("systemctl", "--user", "is-active", "--quiet", f"{PREFIX}{a.port}.service").returncode: raise SystemExit(f"gc-emulator: no emulator of `start` runs on port {a.port}.")
    done = run("systemctl", "--user", "stop", f"{PREFIX}{a.port}.service")
    if done.returncode: raise SystemExit("gc-emulator: " + done.stderr.strip()[:300])
    print(f"Stopped the emulator on port {a.port}.")


def main():
    p = argparse.ArgumentParser(prog="gc-emulator", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="gc-emulator " + VERSION)
    s = p.add_subparsers(dest="do", required=True)
    b = s.add_parser("start"); b.add_argument("avd"); b.add_argument("--port", type=int, required=True); b.add_argument("--memory", type=int, default=GUEST)
    s.add_parser("protect"); s.add_parser("list")
    e = s.add_parser("stop"); e.add_argument("port", type=int)
    words, options = sys.argv[1:], []
    if "--" in words: words, options = words[:words.index("--")], words[words.index("--") + 1:]
    a = p.parse_args(words); a.options = options
    if options and a.do != "start": p.error("only start takes emulator options")
    if a.do == "list": print(json.dumps({"available_mb": available(), "reserve_mb": RESERVE, "emulators": emulators()}, indent=2)); return 0
    return {"start": start, "protect": protect, "stop": stop}[a.do](a) or 0


if __name__ == "__main__": sys.exit(main())
