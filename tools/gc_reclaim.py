#!/usr/bin/python3 -I
"""gc-reclaim: free storage and memory on a GoreeCloud server, only when it helps and only what can be rebuilt.

What it may remove, always checked again right before removal:
  * Go build cache entries that have not been used for a while
  * unused Docker build cache past an age limit
  * container images with no name, no digest and no container
  * build folders that Git ignores, inside Git work folders idle for 7 or more days, or 2 days from 80 percent use on
  * from 90 percent use on: Cargo build folders that a newer one beside them has replaced, unused for 1 day
What it may stop, only while memory is short: build daemons of this account with no client, no work and no CPU use.
It never touches volumes, databases, backups, named images, containers, source, keys, finished packages or other drives.
"""
import argparse, contextlib, datetime, fcntl, glob, json, os, re, shutil, signal, stat, subprocess, sys, time

VERSION = "0.1.7"
DAY = 86400
H = os.path.realpath(os.path.expanduser("~"))
WARN, CRIT, EMERG = 80, 90, 95
NAMES = {"node_modules", ".gradle", ".dart_tool", ".cxx", "build", "target", ".next", "cargo-target", ".cargo-target", "gradle-home", ".gradle-home"}
KEEP_UNDER = ("/.local/share/", "/.local/opt/", "/.local/bin/", "/.npm/", "/.codex/", "/.config/", "/.ssh/", "/.gnupg/", "/Android/", "/.android/", "/.gradle/", "/.mozbuild/", "/Qt/", "/snap/", "/.cargo/", "/.rustup/", "/go/")
KEEP_FILE = ".gc-keep"
TAG = "CACHEDIR.TAG"
SECRET = re.compile(r"\.(jks|keystore|p12|pfx|kdbx|luks|pem|key)$|^(gradle|local|key|keystore|signing)\.properties$|^id_(rsa|ed25519)$|^\.env")
PACKAGE = re.compile(r"\.(apk|aab|deb|rpm|appimage|msi|msix|exe|dmg|flatpak|snap|whl|xpi|crx|ipa|zip|tgz|tar\.\w+)$", re.I)
IDLE_DAYS = 7
FILLING_DAYS = 2  # from 80 percent use on
ENGINES = ("docker", "podman")
DAEMON = re.compile(r"org\.gradle\.launcher\.daemon\.bootstrap\.GradleDaemon|org\.jetbrains\.kotlin\.daemon\.KotlinCompileDaemon")


def state_dir():
    p = H + "/.local/state/gc-reclaim"
    os.makedirs(p, mode=0o700, exist_ok=True)
    return p


def sh(*a, timeout=600):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", type(e).__name__


def read(path, mode="r"):
    with open(path, mode) as f: return f.read()


# ---------- measuring ----------

def percent(used, avail):
    """Match df: used share rounded up."""
    if type(used) is not int or type(avail) is not int or used < 0 or avail < 0 or used + avail <= 0:
        raise ValueError("invalid disk sample")
    return (100 * used + used + avail - 1) // (used + avail)


def disk(path=None):
    v = os.statvfs(path or H)
    return percent(v.f_blocks - v.f_bfree, v.f_bavail), v.f_bavail * v.f_frsize


def band(pct, prior="normal"):
    """Policy bands, with a 2 point margin before a band is left again."""
    if pct >= EMERG or prior == "emergency" and pct >= EMERG - 2: return "emergency"
    if pct >= CRIT or prior in ("critical", "emergency") and pct >= CRIT - 2: return "critical"
    if pct >= WARN or prior in ("warning", "critical", "emergency") and pct >= WARN - 2: return "warning"
    return "normal"


def memory(root="/proc"):
    m = {}
    for line in read(root + "/meminfo").splitlines():
        k, v = line.split(":"); m[k] = int(v.split()[0]) * 1024
    psi = 0.0
    with contextlib.suppress(OSError, ValueError, AttributeError):
        psi = float(re.search(r"^some .*avg300=([\d.]+)", read(root + "/pressure/memory"), re.M).group(1))
    swap = m.get("SwapTotal", 0)
    return {"available_pct": 100 * m["MemAvailable"] // m["MemTotal"], "available": m["MemAvailable"],
            "swap_pct": 100 * (swap - m.get("SwapFree", 0)) // swap if swap else 0, "stall_pct": psi}


def memory_short(m):
    """Low memory alone is normal use. Only real shortage counts: almost nothing free, or programs waiting for memory."""
    return m["available_pct"] < 10 or m["stall_pct"] >= 20 or m["swap_pct"] >= 85 and m["available_pct"] < 25


# ---------- what is in use ----------

def mounts():
    out = []
    for line in read("/proc/self/mountinfo").splitlines():
        p = re.sub(r"\\(\d{3})", lambda x: chr(int(x.group(1), 8)), line.split()[4])
        if p.startswith(H + "/"): out.append(p)
    return out


def container_paths():
    """Folders that containers use. None means an installed engine did not answer, so nothing may be assumed."""
    out = set()
    for e in ENGINES:
        if not shutil.which(e): continue
        rc, ids, _ = sh(e, "ps", "-aq", "--no-trunc")
        if rc: return None
        if not ids.split(): continue
        rc, txt, _ = sh(e, "inspect", *ids.split())
        if rc: return None
        for c in json.loads(txt):
            out |= {os.path.realpath(m["Source"]) for m in c.get("Mounts") or [] if m.get("Source", "").startswith("/")}
    return out


def in_use():
    out = set()
    for p in os.listdir("/proc"):
        if not p.isdigit() or int(p) == os.getpid(): continue
        ls = [f"/proc/{p}/cwd", f"/proc/{p}/exe"]
        with contextlib.suppress(OSError): ls += [f"/proc/{p}/fd/{f}" for f in os.listdir(f"/proc/{p}/fd")]
        for l in ls:
            with contextlib.suppress(OSError): out.add(os.readlink(l))
        with contextlib.suppress(OSError):
            for a in read(f"/proc/{p}/cmdline", "rb").split(b"\0"):
                a = a.decode(errors="replace"); i = a.find(H + "/")
                if i >= 0: out.add(a[i:])
    return out


def used(top, paths): return any(x == top or x.startswith(top + "/") for x in paths)


def running(pattern):
    """True when a program of this account matches."""
    rx = re.compile(pattern)
    for p in os.listdir("/proc"):
        if not p.isdigit() or int(p) == os.getpid(): continue
        with contextlib.suppress(OSError):
            if rx.search(cmdline(p)): return True
    return False


# ---------- storage steps: each returns {count, bytes, kept, note} ----------

def step_go(apply, age):
    r = {"count": 0, "bytes": 0}
    top = H + "/.cache/go-build"
    if not os.path.isdir(top) or os.path.realpath(top) != top: return dict(r, note="not present")
    if running(r"(^|/)go (build|test|install|run|vet|generate)\b|/pkg/tool/[^ ]+/(compile|link) "): return dict(r, note="Go build running, skipped")
    limit = time.time() - age
    for d in sorted(os.listdir(top)):
        if not re.fullmatch(r"[0-9a-f]{2}", d): continue
        for f in os.scandir(f"{top}/{d}"):
            if not re.fullmatch(r"[0-9a-f]{64}-[ad]", f.name): continue
            with contextlib.suppress(OSError):
                s = f.stat(follow_symlinks=False)
                if not stat.S_ISREG(s.st_mode) or s.st_mtime > limit: continue
                if apply: os.unlink(f.path)
                r["count"] += 1; r["bytes"] += s.st_blocks * 512
    return r


def size(text):
    m = re.search(r"([\d.]+)\s*([kKMGT]?)B", text)
    return int(float(m.group(1)) * 1000 ** " KMGT".index(m.group(2).upper() or " ")) if m else 0


BUILDING = r"docker(-buildx|-compose)? (buildx |compose |image )?.*\b(build|bake|up)\b|\b(podman|buildah) .*\bbuild\b"


def step_cache(apply, age, everything):
    r = {"count": 0, "bytes": 0}
    if not shutil.which("docker"): return dict(r, note="no Docker")
    if running(BUILDING): return dict(r, note="container build running, skipped")
    if not apply:
        rc, out, _ = sh("docker", "system", "df", "--format", "{{.Type}}|{{.Reclaimable}}")
        if rc: return dict(r, note="Docker did not answer", failed=True)
        line = next((l for l in out.splitlines() if l.startswith("Build Cache|")), "")
        return dict(r, bytes=size(line), note="upper limit, before the age check")
    a = ["docker", "builder", "prune", "-f", "--filter", f"until={max(1, age // 3600)}h"] + (["-a"] if everything else [])
    rc, out, _ = sh(*a, timeout=1800)
    if rc: return dict(r, note="Docker refused", failed=True)
    total = [l for l in out.splitlines() if l.startswith("Total")]
    return dict(r, bytes=size(total[-1]) if total else 0)


def created(text):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)$", text or "")
    if not m: raise ValueError("unknown image date")
    return datetime.datetime.fromisoformat(m.group(1) + m.group(2).replace("Z", "+00:00")).timestamp()


def spare_image(i, busy, age):
    """No name, no digest, no container, not marked to keep, and old enough."""
    try: old = time.time() - created(i.get("Created")) >= age
    except ValueError: return False
    labels = (i.get("Config") or {}).get("Labels") or {}
    return old and not i.get("RepoTags") and not i.get("RepoDigests") and "gc.keep" not in labels and not any(i["Id"].removeprefix("sha256:").startswith(b) for b in busy)


def images_in_use(e):
    busy = set()
    if e == "podman":  # unfinished builds are containers that only this list shows
        rc, out, _ = sh(e, "ps", "-a", "--external", "--no-trunc", "--format", "{{.ImageID}}")
        if rc: return None
        busy = {x.removeprefix("sha256:") for x in out.split()}
    rc, ids, _ = sh(e, "ps", "-aq", "--no-trunc")
    if rc: return None
    if not ids.split(): return busy
    rc, out, _ = sh(e, "inspect", *ids.split())
    return busy | {c["Image"].removeprefix("sha256:") for c in json.loads(out)} if not rc else None


def step_images(e, apply, age):
    r = {"count": 0, "bytes": 0, "kept": 0}
    if not shutil.which(e): return dict(r, note="not installed")
    if running(BUILDING): return dict(r, note="container build running, skipped")
    rc, out, _ = sh(e, "image", "ls", "-q", "--no-trunc", "--filter", "dangling=true")
    busy = images_in_use(e)
    if rc or busy is None: return dict(r, note=e + " did not answer", failed=True)
    for ref in sorted(set(out.split())):
        rc, txt, _ = sh(e, "image", "inspect", ref)
        if rc: continue
        i = json.loads(txt)[0]
        if not spare_image(i, busy, age): r["kept"] += 1; continue
        if apply:
            busy = images_in_use(e)
            if busy is None or not spare_image(i, busy, age): r["kept"] += 1; continue
            if sh(e, "image", "rm", i["Id"])[0]: r["kept"] += 1; continue  # never forced
        r["count"] += 1; r["bytes"] += i.get("Size", 0)
    if r["bytes"]: r["note"] = "shared layers may make the real gain smaller"
    return r


def git(p, *a):
    return subprocess.run(["git", "-C", p, *a], capture_output=True, text=True, env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"), timeout=120)


def newest_source(root, seen):
    """Newest change to source files and Git state in a work folder, ignoring build output."""
    if root in seen: return seen[root]
    n = 0
    for r, ds, fs in os.walk(root):
        ds[:] = [d for d in ds if d not in NAMES and d not in (".git", ".venv", "venv")]
        for f in fs:
            with contextlib.suppress(OSError): n = max(n, os.lstat(os.path.join(r, f)).st_mtime)
    g = git(root, "rev-parse", "--absolute-git-dir").stdout.strip()
    for f in ("HEAD", "index", "logs/HEAD"):
        with contextlib.suppress(OSError): n = max(n, os.lstat(os.path.join(g, f)).st_mtime)
    seen[root] = n
    return n


def folder_reason(p, busy, boxes, seen, days=IDLE_DAYS):
    """Why a build folder must stay, or None. Also returns its size."""
    if not p.startswith(H + "/") or os.path.realpath(p) != p or not os.path.isdir(p): return "gone or a link", 0
    if os.path.basename(p) not in NAMES or any((p + "/").startswith(H + k) for k in KEEP_UNDER): return "installed tool or other type", 0
    d = os.path.dirname(p)
    root = git(d, "rev-parse", "--show-toplevel").stdout.strip()
    if not root.startswith(H + "/"): return "not in a Git work folder", 0
    if git(d, "check-ignore", "-q", p).returncode: return "not ignored by Git", 0
    r = git(d, "ls-files", "--", p)
    if r.returncode or r.stdout.strip(): return "holds tracked files", 0
    if any(os.path.exists(x + "/" + KEEP_FILE) for x in (p, root)): return "marked to keep", 0
    if used(root, busy | boxes) or any(root.startswith(b + "/") for b in boxes if b.startswith(H + "/")): return "work folder in use", 0
    now = time.time()
    if now - newest_source(root, seen) < days * DAY: return "work folder changed lately", 0
    bad, total, new, _ = contents(p)
    if bad == "another drive": return bad, 0
    if now - new < days * DAY: return "changed lately", total
    return bad, total


def contents(p):
    """What a build folder holds: a reason to keep it, its size, its last write and its last write or read."""
    dev = os.lstat(H).st_dev; total = 0; new = 0; touched = 0; bad = None
    for r, ds, fs in os.walk(p):
        if os.lstat(r).st_dev != dev: return "another drive", 0, 0, 0
        if ".git" in ds or ".git" in fs: bad = "holds a Git repository"
        for f in fs:
            s = os.lstat(os.path.join(r, f)); new = max(new, s.st_mtime)
            if f != TAG: touched = max(touched, s.st_mtime, s.st_atime)  # this tool reads the tag itself
            if s.st_nlink == 1: total += s.st_blocks * 512
            if "/node_modules" not in r + "/" or f.endswith((".jks", ".keystore")):
                if SECRET.search(f): bad = bad or "may hold keys or settings"
                elif PACKAGE.search(f): bad = bad or "holds a finished package"
    return bad, total, new, touched


def cargo_output(p):
    """True for a folder that Cargo itself marked as its build output, under any name."""
    try:
        if os.path.islink(p) or not stat.S_ISREG(os.lstat(f"{p}/{TAG}").st_mode): return False
        with open(f"{p}/{TAG}", errors="replace") as f: text = f.read(400)
    except OSError: return False
    q = glob.escape(p)
    return text.startswith("Signature: 8a477f597d28d172789f06886806bc55") and "created by cargo" in text and bool(glob.glob(q + "/*/.fingerprint") or glob.glob(q + "/*/*/.fingerprint"))


def named(p):
    """True when a program, a service or a scheduled job names the folder, even if it is not using it now."""
    rx = re.compile(re.escape(p) + r"(?![\w.-])"); texts = [sh("crontab", "-l")[1]]
    for n in os.listdir("/proc"):
        if not n.isdigit() or int(n) == os.getpid(): continue
        for f in ("cmdline", "environ"):
            with contextlib.suppress(OSError): texts.append(read(f"/proc/{n}/{f}", "rb").decode(errors="replace"))
    for top in (H + "/.config/systemd/user", H + "/.local/share/systemd/user", "/etc/systemd/user", "/etc/systemd/system"):
        for r, _, fs in os.walk(top):
            for f in fs:
                with contextlib.suppress(OSError): texts.append(read(os.path.join(r, f), "rb").decode(errors="replace"))
    return any(rx.search(re.sub(r"%h|\$HOME\b|\$\{HOME\}|(?<![\w/.])~(?=/)", lambda _: H, t)) for t in texts)


def replaced_reason(p, busy, boxes, seen):
    """Why a Cargo build folder must stay, or None. Also returns its size. The newest of a group always stays."""
    if not p.startswith(H + "/") or os.path.realpath(p) != p or not cargo_output(p): return "gone, a link or not Cargo output", 0
    if any((p + "/").startswith(H + k) for k in KEEP_UNDER): return "installed tool or other type", 0
    d = os.path.dirname(p)
    others = [q for q in (f"{d}/{n}" for n in sorted(os.listdir(d))) if q != p and cargo_output(q)]
    if not others: return "nothing newer beside it", 0
    root = git(d, "rev-parse", "--show-toplevel").stdout.strip()
    if any(os.path.exists(x + "/" + KEEP_FILE) for x in (p, d, root or d)): return "marked to keep", 0
    if root:
        if git(d, "check-ignore", "-q", p).returncode: return "not ignored by Git", 0
        r = git(d, "ls-files", "--", p)
        if r.returncode or r.stdout.strip(): return "holds tracked files", 0
    if used(p, busy | boxes) or any(p.startswith(b + "/") for b in boxes if b.startswith(H + "/")): return "in use", 0
    bad, total, new, touched = contents(p)
    if bad: return bad, total
    if time.time() - touched < DAY: return "used in the last day", total
    for q in others:
        if q not in seen: seen[q] = contents(q)[2]
    if not any(seen[q] > new for q in others): return "nothing newer beside it", total
    return ("named by a program or service" if named(p) else None), total


@contextlib.contextmanager
def cargo_locks(p):
    """Hold Cargo's own locks, so that no build can start in the folder. Gives False when a build has one."""
    fds = []; ok = True; q = glob.escape(p)
    try:
        for f in glob.glob(q + "/*/.cargo*lock") + glob.glob(q + "/*/*/.cargo*lock"):
            try:
                fds.append(os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)); fcntl.flock(fds[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError: ok = False; break
        yield ok
    finally:
        for fd in fds: os.close(fd)


def find_folders(cargo=None):
    """Build folders by name. With a list, Cargo output under any name is added to it."""
    skip = set(mounts()); dev = os.lstat(H).st_dev
    for r, ds, fs in os.walk(H):
        if cargo is not None and TAG in fs and cargo_output(r): cargo.append(r)
        keep = []
        for d in ds:
            q = os.path.join(r, d)
            if q in skip or d == ".git" or any((q + "/").startswith(H + k) for k in KEEP_UNDER): continue
            with contextlib.suppress(OSError):
                if os.lstat(q).st_dev != dev: continue
                if d in NAMES:
                    if cargo is not None and cargo_output(q): cargo.append(q)
                    yield q
                else: keep.append(d)
        ds[:] = keep


def step_folders(apply, cargo=None, days=IDLE_DAYS):
    r = {"count": 0, "bytes": 0, "kept": 0, "reasons": {}}
    boxes = container_paths()
    if boxes is None: return dict(r, note="a container engine did not answer, skipped", failed=True)
    ok = []; seen = {}; busy = in_use()
    for p in find_folders(cargo):
        try: why, t = folder_reason(p, busy, boxes, seen, days)
        except (OSError, subprocess.SubprocessError): why, t = "could not be checked", 0
        if why: r["kept"] += 1; r["reasons"][why] = r["reasons"].get(why, 0) + 1
        else: ok.append((t, p))
    with open(state_dir() + "/removed.tsv", "a") as log:
        for t, p in ok:
            if apply:
                try:
                    if folder_reason(p, in_use(), boxes, {}, days)[0]: r["kept"] += 1; continue
                    shutil.rmtree(p)
                except (OSError, subprocess.SubprocessError): r["kept"] += 1; continue
                log.write(f"{int(time.time())}\t{t}\t{p}\n"); log.flush()
            r["count"] += 1; r["bytes"] += t
            if cargo and p in cargo: cargo.remove(p)
    return r


def step_replaced(apply, cargo):
    """Only for a drive at 90 percent or more: Cargo output that a newer folder beside it has replaced."""
    r = {"count": 0, "bytes": 0, "kept": 0, "reasons": {}}
    boxes = container_paths()
    if boxes is None: return dict(r, note="a container engine did not answer, skipped", failed=True)
    seen = {}; busy = in_use()
    def keep(why): r["kept"] += 1; r["reasons"][why] = r["reasons"].get(why, 0) + 1
    with open(state_dir() + "/removed.tsv", "a") as log:
        for p in cargo:
            try:
                why, t = replaced_reason(p, busy, boxes, seen)
                if why: keep(why); continue
                if apply:
                    boxes = container_paths()
                    if boxes is None: return dict(r, note="a container engine stopped answering", failed=True)
                    why = replaced_reason(p, in_use(), boxes, {})[0]
                    if why: keep(why); continue
                    with cargo_locks(p) as free:
                        if not free: keep("in use"); continue
                        shutil.rmtree(p)
                    log.write(f"{int(time.time())}\t{t}\t{p}\n"); log.flush()
            except (OSError, subprocess.SubprocessError): keep("could not be checked or removed"); continue
            r["count"] += 1; r["bytes"] += t
    return r


# ---------- memory ----------

def stat_of(pid):
    """Parent, CPU ticks and start time."""
    f = read(f"/proc/{pid}/stat").rsplit(")", 1)[1].split()
    return int(f[1]), int(f[11]) + int(f[12]), int(f[19])


def cmdline(pid): return read(f"/proc/{pid}/cmdline", "rb").replace(b"\0", b" ").decode(errors="replace")


def has_client(pid):
    """True when any network connection of the program is open. Unknown counts as open."""
    try:
        inodes = {l[8:-1] for f in os.listdir(f"/proc/{pid}/fd") for l in [os.readlink(f"/proc/{pid}/fd/{f}")] if l.startswith("socket:[")}
        for t in ["tcp"] + ["tcp6"] * os.path.exists("/proc/self/net/tcp6"):  # a server may have no IPv6
            for line in read(f"/proc/{pid}/net/{t}").splitlines()[1:]:
                c = line.split()
                if c[3] == "01" and c[9] in inodes: return True
        return False
    except OSError: return True


def daemons():
    out = {}; kids = {}
    for p in os.listdir("/proc"):
        if not p.isdigit(): continue
        with contextlib.suppress(OSError, IndexError, ValueError):
            pp, ticks, start = stat_of(p); c = cmdline(p)
            mine = os.stat(f"/proc/{p}").st_uid == os.getuid() and DAEMON.search(c)
            if mine: out[f"{p}:{start}"] = ticks
            else: kids.setdefault(pp, []).append(int(p))
    # A daemon with a working child, such as a test runner, is busy.
    return {k: t for k, t in out.items() if int(k.split(":")[0]) not in kids}


def idle_daemons(before, now, seconds):
    """Same program, watched for 15 minutes or more, under 1% CPU."""
    if seconds < 900: return []
    limit = seconds * os.sysconf("SC_CLK_TCK") * 0.01
    return [k for k, t in now.items() if k in before and 0 <= t - before[k] <= limit]


def step_memory(apply, st):
    r = {"count": 0, "bytes": 0}
    now = time.time(); cur = daemons(); prev = st.get("daemons") or {}
    if not prev.get("t") or now - prev["t"] >= 900 or not set(cur) <= set(prev.get("ticks", {})):
        st["daemons"] = {"t": now, "ticks": cur}
    for k in idle_daemons(prev.get("ticks", {}), cur, now - prev.get("t", now)):
        pid, start = map(int, k.split(":"))
        try:
            if has_client(pid) or k not in daemons(): continue
            rss = int(re.search(r"VmRSS:\s+(\d+)", read(f"/proc/{pid}/status")).group(1)) * 1024
            fd = os.pidfd_open(pid)
            try:
                if stat_of(pid)[2] != start: continue
                if apply: signal.pidfd_send_signal(fd, signal.SIGTERM)
            finally: os.close(fd)
        except (OSError, AttributeError): continue
        r["count"] += 1; r["bytes"] += rss
    return r


def biggest(n=3):
    out = []
    for p in os.listdir("/proc"):
        if not p.isdigit(): continue
        with contextlib.suppress(OSError):
            t = read(f"/proc/{p}/status")
            kb = sum(int(x) for x in re.findall(r"^Vm(?:RSS|Swap):\s+(\d+)", t, re.M))
            out.append((kb, re.search(r"^Name:\s+(.+)", t).group(1)))
    return ", ".join(f"{name} {kb / 1048576:.1f} GB" for kb, name in sorted(out, reverse=True)[:n])


# ---------- running ----------

def gb(n): return f"{n / 1e9:.2f} GB"


def notify(title, body, level, repeat):
    """Notify shows which server sent an alert, so the title does not repeat it."""
    tool = H + "/.local/bin/gc-notify"
    if not os.path.exists(tool): return "no alert tool"
    rc, _, _ = sh("/usr/bin/python3", "-I", "-B", tool, "send", "--topic", "servers/failures", "--title", title, "--body", body, "--level", level, "--repeat-after", str(repeat), timeout=180)
    return {0: "sent", 75: "waiting to be sent"}.get(rc, "failed")


def load():
    try: return json.loads(read(state_dir() + "/state.json"))
    except (OSError, ValueError): return {}


def save(st):
    p = state_dir() + "/state.json"
    with open(p + ".new", "w") as f: json.dump(st, f, indent=1)
    os.replace(p + ".new", p)


def storage(apply, short, full=False):
    """short: the disk is filling, so cached files may be younger. full: it is at 90 percent or more."""
    age = DAY if short else 2 * DAY
    steps = {"go cache": lambda: step_go(apply, age), "docker build cache": lambda: step_cache(apply, age, short)}
    for e in ENGINES: steps[e + " images"] = lambda e=e: step_images(e, apply, DAY)
    cargo = [] if full else None
    steps["build folders"] = lambda: step_folders(apply, cargo, FILLING_DAYS if short or full else IDLE_DAYS)
    if full: steps["replaced build folders"] = lambda: step_replaced(apply, cargo)
    out = {}
    for name, f in steps.items():
        try: out[name] = f()
        except Exception as x: out[name] = {"count": 0, "bytes": 0, "note": "stopped: " + type(x).__name__, "failed": True}
    return out


def record(kind, before, after, res):
    line = {"time": int(time.time()), "kind": kind, "used_before": before[0], "used_after": after[0], "freed": max(0, after[1] - before[1]), "steps": res}
    with open(state_dir() + "/runs.jsonl", "a") as f: f.write(json.dumps(line) + "\n")
    return line


def due(st, pct, now, hour):
    """Which storage run is due: 'pressure', 'daily' or None. Runs that gained little are spaced out.
    From 90 percent on, only earlier runs at that level count, so an earlier wait cannot delay the first one."""
    if pct >= CRIT: return "pressure" if now - st.get("full", 0) >= 3600 * 2 ** min(st.get("full_futile", 0), 4) else None
    b = band(pct, st.get("band", "normal"))
    if b != "normal":
        wait = {"warning": 6, "critical": 1, "emergency": 1}[b] * 3600 * 2 ** min(st.get("futile", 0), 4)
        return "pressure" if now - st.get("pressure", 0) >= min(wait, DAY) else None
    gap = now - st.get("daily", 0)
    return "daily" if gap >= 20 * 3600 and 1 <= hour <= 3 or gap >= 36 * 3600 else None


def auto():
    st = load(); now = time.time()
    pct, free = disk(); full = pct >= CRIT
    if not full: st["full_futile"] = 0  # below 90 percent the longer wait ends
    kind = due(st, pct, now, time.localtime().tm_hour)
    st["band"] = band(pct, st.get("band", "normal"))
    if kind:
        res = storage(True, kind == "pressure", full)
        after = disk(); line = record(kind, (pct, free), after, res)
        st["daily"] = now; st["failed_steps"] = [k for k, v in res.items() if v.get("failed")]
        if kind == "pressure":
            little = line["freed"] < 200_000_000
            st["pressure"] = now; st["futile"] = st.get("futile", 0) + 1 if little else 0
            if full: st["full"] = now; st["full_futile"] = st.get("full_futile", 0) + 1 if little else 0
        print(f"{kind}: {pct}% to {after[0]}%, freed {gb(line['freed'])}")
        pct = after[0]; free = after[1]
        b = st["band"] = band(pct, st["band"])  # the margin also counts right after a cleanup
        if kind == "pressure" and b != "normal":
            st["alert"] = notify(f"Drive still {pct}% full after cleanup",
                                 f"Freed {gb(line['freed'])}. {gb(free)} is left. What remains needs a decision. See: gc-reclaim status",
                                 "warning" if b == "warning" else "critical", 1440 if b == "warning" else 240)
    if not kind and st["band"] in ("critical", "emergency"):
        st["alert"] = notify(f"Drive {pct}% full", f"{gb(free)} is left. Automatic cleanup is active.", "critical", 240)
    m = memory()
    if memory_short(m):
        r = step_memory(True, st); st["short"] = st.get("short", 0) + 1
        if r["count"]: record("memory", (pct, free), (pct, free), {"idle build daemons": r}); print("memory: stopped", r["count"], "idle build daemons")
        elif st["short"] == 3 or st["short"] > 3 and st["short"] % 24 == 0:
            st["alert"] = notify("Memory is short", f"{m['available_pct']}% free, swap {m['swap_pct']}% used. Largest: {biggest()}. Nothing else is safe to stop automatically.", "warning", 240)
    else:
        st["short"] = 0; st.pop("daemons", None)
    st["checked"] = now; save(st)


def show(res):
    for k, v in res.items():
        extra = [x for x in (f"{v['kept']} kept" if v.get("kept") else "", v.get("note", "")) if x]
        print(f"  {k}: {gb(v['bytes'])}, {v['count']} items" + (" (" + "; ".join(extra) + ")" if extra else ""))
        for w, n in sorted(v.get("reasons", {}).items(), key=lambda x: -x[1]): print(f"      kept {n}: {w}")


SERVICE = """[Unit]
Description=Free storage and memory when it is needed

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B %h/.local/bin/gc-reclaim auto
UMask=0077
Nice=19
IOSchedulingClass=idle
CPUQuota=50%
MemoryMax=512M
TimeoutStartSec=2h
"""
TIMER = """[Unit]
Description=Check storage and memory every 10 minutes

[Timer]
OnBootSec=5min
OnUnitInactiveSec=10min
RandomizedDelaySec=30s

[Install]
WantedBy=timers.target
"""


def install():
    here = os.path.realpath(__file__); target = H + "/.local/bin/gc-reclaim"; units = H + "/.config/systemd/user"
    os.makedirs(os.path.dirname(target), exist_ok=True); os.makedirs(units, exist_ok=True)
    if here != target:
        shutil.copyfile(here, target + ".new"); os.chmod(target + ".new", 0o755); os.replace(target + ".new", target)
    fail = "OnFailure=goreecloud-notify-failure@%N.service\n" if os.path.exists(units + "/goreecloud-notify-failure@.service") else ""
    # Podman needs its own privileged helper to read its image store.
    lock = "" if shutil.which("podman") else "NoNewPrivileges=yes\n"
    for name, text in (("gc-reclaim.service", SERVICE.replace("\n\n[Service]", "\n" + fail + "\n[Service]", 1) + lock), ("gc-reclaim.timer", TIMER)):
        with open(f"{units}/{name}", "w") as f: f.write(text)
    for a in (["daemon-reload"], ["enable", "--now", "gc-reclaim.timer"]):
        rc, _, err = sh("systemctl", "--user", *a)
        if rc: print(err.strip(), file=sys.stderr); return 1
    linger = sh("loginctl", "show-user", str(os.getuid()), "-p", "Linger", "--value")[1].strip()
    print("installed", VERSION, "| runs while signed out:", linger or "unknown")
    return 0


def main():
    ap = argparse.ArgumentParser(prog="gc-reclaim", description="Free storage and memory, only what can be rebuilt.")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="show use, bands and the last runs")
    run = sub.add_parser("run", help="show what could go; removes only with --apply")
    run.add_argument("--apply", action="store_true"); run.add_argument("--short", action="store_true", help="use the age limits for a filling drive"); run.add_argument("--full", action="store_true", help="use the rules for a drive at 90 percent or more")
    sub.add_parser("auto", help="used by the timer"); sub.add_parser("install", help="install for this account and start the timer")
    a = ap.parse_args(); os.umask(0o077)
    if os.getuid() == 0: sys.exit("run this as the normal account, not as root")
    if a.cmd == "install": return install()
    if a.cmd == "status":
        st = load(); pct, free = disk(); m = memory()
        print(f"drive {pct}% used, {gb(free)} free, {band(pct, st.get('band', 'normal'))}")
        print(f"memory {m['available_pct']}% available, swap {m['swap_pct']}% used, waiting {m['stall_pct']}%, {'short' if memory_short(m) else 'normal'}")
        if st.get("failed_steps"): print("last run could not finish:", ", ".join(st["failed_steps"]))
        with contextlib.suppress(OSError):
            for l in read(state_dir() + "/runs.jsonl").splitlines()[-5:]:
                j = json.loads(l); print(time.strftime("%Y-%m-%d %H:%M", time.localtime(j["time"])), j["kind"], f"{j['used_before']}% to {j['used_after']}%, freed {gb(j['freed'])}")
        return 0
    with open(state_dir() + "/lock", "w") as lock:
        try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError: print("another run is active"); return 0 if a.cmd == "auto" else 75
        if a.cmd == "auto": auto(); return 0
        before = disk(); res = storage(a.apply, a.short or a.full, a.full); after = disk()
        print("removed" if a.apply else "could be removed (nothing was changed)"); show(res)
        if a.apply: print(f"drive {before[0]}% to {after[0]}%, freed {gb(record('manual', before, after, res)['freed'])}")
        return 1 if any(v.get("failed") for v in res.values()) else 0


if __name__ == "__main__": sys.exit(main())
