"""Isolated checks for gc-reclaim. Uses a temporary home and stand-in container engines; never touches real data."""
import importlib.machinery, importlib.util, json, os, pathlib, shutil, stat, subprocess, sys, tempfile, time, types, unittest

SRC = os.path.realpath(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else os.path.join(os.path.dirname(__file__), "..", "tools", "gc_reclaim.py"))
OLD = time.time() - 30 * 86400
STUB = '''#!/usr/bin/python3
import json, sys, pathlib
D = pathlib.Path(__file__).with_name("engine.json"); d = json.loads(D.read_text()); a = sys.argv[1:]
with open(str(D) + ".log", "a") as f: f.write(" ".join(a) + "\\n")
if d.get("down"): sys.exit(1)
if a[:2] == ["ps", "-aq"]: print("\\n".join(c["Id"] for c in d["containers"]))
elif a[:3] == ["ps", "-a", "--external"]: print("\\n".join(d.get("external", [])))
elif a[0] == "inspect": print(json.dumps([c for c in d["containers"] if c["Id"] in a[1:]]))
elif a[:2] == ["image", "ls"]: print("\\n".join(i["Id"] for i in d["images"] if not i["RepoTags"]))
elif a[:2] == ["image", "inspect"]: print(json.dumps([i for i in d["images"] if i["Id"] == a[2]]))
elif a[:2] == ["image", "rm"]:
    if a[2] in d.get("refuse", []): sys.exit(1)
    d["images"] = [i for i in d["images"] if i["Id"] != a[2]]; D.write_text(json.dumps(d))
elif a[:2] == ["builder", "prune"]: print("Total:\\t1.5GB")
elif a[:2] == ["system", "df"]: print("Images|1GB (5%)\\nBuild Cache|2GB")
'''


def image(n, tags=(), digests=(), age=30, labels=None):
    return {"Id": "sha256:" + n * 64, "RepoTags": list(tags), "RepoDigests": list(digests), "Size": 10, "Config": {"Labels": labels},
            "Created": time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(time.time() - age * 86400))}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.h = os.path.realpath(self.tmp.name) + "/home"; os.makedirs(self.h)
        loader = importlib.machinery.SourceFileLoader("gcr", SRC); spec = importlib.util.spec_from_loader("gcr", loader)
        self.m = importlib.util.module_from_spec(spec); sys.dont_write_bytecode = True; loader.exec_module(self.m)
        self.m.H = self.h; self.m.ENGINES = (); self.m.running = lambda p: False
        self.path = os.environ["PATH"]; self.addCleanup(lambda: os.environ.__setitem__("PATH", self.path))

    def engine(self, name="docker", **d):
        b = pathlib.Path(self.tmp.name, "bin"); b.mkdir(exist_ok=True); f = b / name; f.write_text(STUB); f.chmod(0o755)
        self.db = b / "engine.json"; self.db.write_text(json.dumps({"containers": [], "images": [], **d}))
        os.environ["PATH"] = f"{b}:{self.path}"; self.m.ENGINES = (name,)

    def repo(self, name, folder="target", files=("out.o",), ignore=True, old=True):
        r = f"{self.h}/{name}"; os.makedirs(f"{r}/{folder}"); g = lambda *a: subprocess.run(["git", "-C", r, "-c", "maintenance.auto=false", "-c", "gc.auto=0", *a], check=True, capture_output=True)
        g("init", "-q"); pathlib.Path(r, ".gitignore").write_text(folder + "/\n" if ignore else "x\n"); pathlib.Path(r, "main.c").write_text("int x;")
        for f in files: pathlib.Path(r, folder, f).write_text("x" * 5000)
        g("add", ".gitignore", "main.c"); g("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "t")
        if old: self.age(r)
        return r

    def age(self, top):
        for r, _, fs in os.walk(top, topdown=False):
            for f in fs: os.utime(os.path.join(r, f), (OLD, OLD), follow_symlinks=False)


class Bands(Base):
    def test_boundaries(self):
        want = {0: "normal", 79: "normal", 80: "warning", 89: "warning", 90: "critical", 94: "critical", 95: "emergency", 100: "emergency"}
        for p, b in want.items(): self.assertEqual(self.m.band(p), b, p)

    def test_margin(self):
        b = self.m.band
        self.assertEqual([b(79, "warning"), b(77, "warning"), b(88, "critical"), b(87, "critical"), b(93, "emergency"), b(92, "emergency")],
                         ["warning", "normal", "critical", "warning", "emergency", "critical"])

    def test_percent(self):
        self.assertEqual(self.m.percent(799, 201), 80); self.assertEqual(self.m.percent(80, 20), 80); self.assertEqual(self.m.percent(0, 5), 0)
        for bad in ((-1, 5), (0, 0), (1.5, 2), (None, 1)): self.assertRaises(ValueError, self.m.percent, *bad)

    def test_schedule(self):
        d = self.m.due; n = 1e9; H = 3600
        self.assertEqual(d({"daily": n - 21 * H}, 50, n, 2), "daily"); self.assertIsNone(d({"daily": n - 21 * H}, 50, n, 14))
        self.assertIsNone(d({"daily": n - 5 * H}, 50, n, 2)); self.assertEqual(d({"daily": n - 37 * H}, 50, n, 14), "daily")
        self.assertEqual(d({"daily": n, "pressure": n - 7 * H}, 82, n, 14), "pressure"); self.assertIsNone(d({"pressure": n - 5 * H}, 82, n, 14))
        self.assertEqual(d({"pressure": n - 2 * H}, 91, n, 14), "pressure")
        self.assertIsNone(d({"pressure": n - 7 * H, "futile": 1}, 82, n, 14)); self.assertEqual(d({"pressure": n - 25 * H, "futile": 9}, 82, n, 14), "pressure")

    def test_schedule_at_90(self):
        d = self.m.due; n = 1e9; H = 3600
        late = {"band": "warning", "pressure": n - 600, "futile": 4}  # a run 10 minutes ago and the longest wait
        self.assertIsNone(d(late, 89, n, 14)); self.assertEqual([d(late, p, n, 14) for p in (90, 94, 95, 100)], ["pressure"] * 4)
        for futile, hours in ((0, 1), (1, 2), (2, 4), (3, 8), (4, 16), (9, 16)):
            s = {"band": "critical", "full_futile": futile}
            self.assertIsNone(d({**s, "full": n - hours * H + 1}, 91, n, 14), futile); self.assertEqual(d({**s, "full": n - hours * H}, 91, n, 14), "pressure", futile)

    def test_memory(self):
        s = lambda a, w, p: self.m.memory_short({"available_pct": a, "swap_pct": w, "stall_pct": p})
        self.assertFalse(s(69, 56, 0.6)); self.assertFalse(s(30, 99, 0)); self.assertFalse(s(12, 40, 3))
        self.assertTrue(s(9, 0, 0)); self.assertTrue(s(50, 0, 25)); self.assertTrue(s(20, 90, 0))


class Folders(Base):
    def test_removes_only_idle_ignored_output(self):
        a = self.repo("idle"); self.repo("busy-lately", old=False); self.repo("tracked-name", ignore=False)
        self.repo("package", files=("app.apk",)); self.repo("keys", files=("release.jks",)); self.repo("env", files=(".env",))
        k = self.repo("marked"); pathlib.Path(k, ".gc-keep").touch()
        os.makedirs(self.h + "/loose/target"); pathlib.Path(self.h, "loose/target/a").write_text("x"); self.age(self.h + "/loose")
        r = self.m.step_folders(False); self.assertEqual(r["count"], 1); self.assertTrue(os.path.isdir(a + "/target"))
        r = self.m.step_folders(True); self.assertEqual(r["count"], 1, r)
        self.assertFalse(os.path.exists(a + "/target")); self.assertTrue(os.path.exists(a + "/main.c"))
        for n in ("busy-lately", "tracked-name", "package", "keys", "env", "marked", "loose"): self.assertTrue(os.path.isdir(f"{self.h}/{n}/target"), n)
        self.assertEqual(self.m.step_folders(True)["count"], 0)
        self.assertIn(a + "/target", pathlib.Path(self.h, ".local/state/gc-reclaim/removed.tsv").read_text())

    def test_two_days_only_while_filling(self):
        def at(name, days, files=("out.o",)):
            r = self.repo(name, files=files, old=False); t = time.time() - days * 86400
            for d, _, fs in os.walk(r):
                for f in fs: os.utime(os.path.join(d, f), (t, t), follow_symlinks=False)
            return r + "/target"
        new = at("one-day", 1.9); mid = at("three-days", 3); old = at("eight-days", 8); pack = at("packed", 3, ("app.apk",)); keys = at("keyed", 3, ("a.jks",))
        self.m.storage(True, False); self.assertFalse(os.path.exists(old)); self.assertTrue(os.path.isdir(mid))
        self.m.storage(True, True); self.assertFalse(os.path.exists(mid))
        for p in (new, pack, keys): self.assertTrue(os.path.isdir(p), p)
        self.assertTrue(os.path.exists(os.path.dirname(mid) + "/main.c"))

    def test_source_change_resets_two_days(self):
        r = self.repo("edited"); pathlib.Path(r, "main.c").write_text("int y;")
        self.m.storage(True, True); self.assertTrue(os.path.isdir(r + "/target"))

    def test_uncommitted_source_survives(self):
        a = self.repo("work"); pathlib.Path(a, "new.c").write_text("only copy"); self.age(a)
        self.m.step_folders(True); self.assertEqual(pathlib.Path(a, "new.c").read_text(), "only copy")

    def test_in_use(self):
        a = self.repo("open"); p = subprocess.Popen(["sleep", "30"], cwd=a)
        try: self.assertEqual(self.m.step_folders(True)["count"], 0)
        finally: p.kill(); p.wait()
        self.assertTrue(os.path.isdir(a + "/target"))

    def test_symlink_and_protected(self):
        out = self.tmp.name + "/outside"; os.makedirs(out); pathlib.Path(out, "keep").write_text("x")
        a = self.repo("link"); os.rename(a + "/target", a + "/t2"); os.symlink(out, a + "/target"); self.age(a)
        b = self.repo("inner"); os.symlink(out, b + "/target/link")
        os.makedirs(self.h + "/.local/share"); c = self.repo(".local/share/app")
        self.m.step_folders(True)
        self.assertTrue(os.path.exists(out + "/keep")); self.assertTrue(os.path.isdir(c + "/target")); self.assertFalse(os.path.exists(b + "/target"))

    def test_container_mounts_and_engine_down(self):
        a = self.repo("served"); self.engine(containers=[{"Id": "c1", "Image": "sha256:z", "Mounts": [{"Source": a + "/target"}]}])
        self.assertEqual(self.m.step_folders(True)["count"], 0)
        self.engine(containers=[{"Id": "c1", "Image": "sha256:z", "Mounts": [{"Source": self.h + "/served"}]}])
        self.assertEqual(self.m.step_folders(True)["count"], 0)
        self.engine(down=True); r = self.m.step_folders(True); self.assertTrue(r["failed"]); self.assertTrue(os.path.isdir(a + "/target"))


class Replaced(Base):
    """Cargo output outside Git, as in a session folder with target3, target8 and target11."""
    TAG = "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n"

    def cargo(self, name, hours, files=("app",), tag=TAG):
        p = pathlib.Path(self.h, name); (p / "debug/.fingerprint").mkdir(parents=True)
        for f in (".cargo-lock", ".fingerprint/x", *files): (p / "debug" / f).write_text("x" * 5000)
        if tag: (p / "CACHEDIR.TAG").write_text(tag)
        self.when(p, hours); return str(p)

    def when(self, p, hours, read=None):
        now = time.time()
        for r, _, fs in os.walk(p):
            for f in fs: os.utime(os.path.join(r, f), (now - (hours if read is None else read) * 3600, now - hours * 3600))

    def go(self, apply=True, full=True):
        res = self.m.storage(apply, True, full); return res.get("replaced build folders"), res

    def test_only_replaced_and_only_when_full(self):
        a, b, c = self.cargo("s/target3", 40), self.cargo("s/target8", 25), self.cargo("s/target11", 1); alone = self.cargo("t/target", 90)
        r, res = self.go(full=False); self.assertIsNone(r); self.assertEqual(res["build folders"]["count"], 0)
        r, _ = self.go(apply=False); self.assertEqual(r["count"], 2, r); self.assertTrue(os.path.isdir(a))
        r, _ = self.go(); self.assertEqual((r["count"], r["kept"]), (2, 2), r)
        self.assertEqual([os.path.exists(x) for x in (a, b, c, alone)], [False, False, True, True])
        self.assertIn(a, pathlib.Path(self.h, ".local/state/gc-reclaim/removed.tsv").read_text())
        self.assertEqual(self.go()[0]["count"], 0)

    def test_newest_stays_even_when_old(self):
        a, b = self.cargo("s/one", 900), self.cargo("s/two", 800); self.go(); self.assertEqual([os.path.exists(a), os.path.exists(b)], [False, True])
        c, d = self.cargo("e/one", 900), self.cargo("e/two", 900); now = time.time() - 9e5
        for p in (c, d):
            for r, _, fs in os.walk(p):
                for f in fs: os.utime(os.path.join(r, f), (now, now))
        self.go(); self.assertTrue(os.path.exists(c) and os.path.exists(d))

    def test_one_day(self):
        a, b = self.cargo("s/a", 23), self.cargo("s/b", 1); self.go(); self.assertTrue(os.path.exists(a))
        self.when(a, 60, read=2); self.go(); self.assertTrue(os.path.exists(a), "read lately")
        self.when(a, 25); self.go(); self.assertFalse(os.path.exists(a)); self.assertTrue(os.path.exists(b))

    def test_keeps_what_is_not_plain_output(self):
        self.cargo("s/new", 1); keep = [self.cargo("s/apk", 60, ("app.apk",)), self.cargo("s/key", 60, ("release.jks",)), self.cargo("s/notag", 60, tag=None), self.cargo("s/other", 60, tag="Signature: 8a477f597d28d172789f06886806bc55\n# by pytest\n")]
        g = self.cargo("s/git", 60); os.makedirs(g + "/debug/.git"); m = self.cargo("s/mark", 60); pathlib.Path(m, ".gc-keep").touch(); self.when(m, 60)
        l = self.cargo("elsewhere", 60); os.symlink(l, self.h + "/s/link"); self.cargo(".local/share/x/new", 1); i = self.cargo(".local/share/x/old", 60)
        r, _ = self.go(); self.assertEqual(r["count"], 0, r)
        for p in (*keep, g, m, l, i): self.assertTrue(os.path.isdir(p), p)

    def test_marked_parent(self):
        a = self.cargo("s/a", 60); self.cargo("s/b", 1); pathlib.Path(self.h, "s/.gc-keep").touch(); self.go(); self.assertTrue(os.path.exists(a))

    def test_in_use(self):
        a = self.cargo("s/a", 60); self.cargo("s/b", 1)
        for kw in ({"cwd": a}, {"env": {**os.environ, "CARGO_TARGET_DIR": a}}, {"env": {**os.environ, "X": "cd $HOME/s/a/debug"}}, {"env": {**os.environ, "X": "ls ~/s/a"}}):
            p = subprocess.Popen(["sleep", "30"], **kw)
            try: time.sleep(0.2); self.assertEqual(self.go()[0]["count"], 0, kw.keys())
            finally: p.kill(); p.wait()
        p = subprocess.Popen(["sleep", "30"], env={**os.environ, "CARGO_TARGET_DIR": a + "-2"})  # a longer name is another folder
        try: time.sleep(0.2); self.assertEqual(self.go()[0]["count"], 1)
        finally: p.kill(); p.wait()

    def test_cargo_lock(self):
        import fcntl
        a = self.cargo("s/a", 60); self.cargo("s/b", 1); self.m.in_use = lambda: set()  # only the lock can tell
        with open(a + "/debug/.cargo-lock") as f:
            fcntl.flock(f, fcntl.LOCK_EX); self.assertEqual(self.go()[0]["reasons"].get("in use"), 1); self.assertTrue(os.path.exists(a))
        self.assertEqual(self.go()[0]["count"], 1)

    def test_service(self):
        a = self.cargo("s/a", 60); self.cargo("s/b", 1); u = pathlib.Path(self.h, ".config/systemd/user"); u.mkdir(parents=True)
        (u / "x.service").write_text("[Service]\nExecStart=%h/s/a/debug/app\n"); self.assertEqual(self.go()[0]["reasons"].get("named by a program or service"), 1)
        (u / "x.service").unlink(); self.assertEqual(self.go()[0]["count"], 1)

    def test_git(self):
        r = self.repo("r", folder="target-old"); shutil.rmtree(r + "/target-old"); a = self.cargo("r/target-old", 60); self.cargo("r/target-new", 1)
        self.assertEqual(self.go()[0]["count"], 1); self.assertFalse(os.path.exists(a))
        self.repo("q", folder="x"); b = self.cargo("q/target-old", 60); self.cargo("q/target-new", 1)
        self.assertEqual(self.go()[0]["reasons"].get("not ignored by Git"), 2); self.assertTrue(os.path.exists(b))

    def test_container(self):
        a = self.cargo("s/a", 60); self.cargo("s/b", 1)
        for m in (a, a + "/debug", self.h + "/s"):
            self.engine(containers=[{"Id": "c1", "Image": "sha256:z", "Mounts": [{"Source": m}]}]); self.assertEqual(self.m.step_replaced(True, [a])["count"], 0, m)
        self.engine(down=True); self.assertTrue(self.m.step_replaced(True, [a])["failed"]); self.assertTrue(os.path.exists(a))
        self.engine(); self.assertEqual(self.m.step_replaced(True, [a])["count"], 1)

    def test_not_counted_twice(self):
        r = self.repo("r"); shutil.rmtree(r + "/target"); self.cargo("r/target", 24 * 30); pathlib.Path(r, ".gitignore").write_text("target*/\n"); self.age(r); self.cargo("r/target2", 24 * 29)
        r, res = self.go(apply=False); self.assertEqual((res["build folders"]["count"], r["count"]), (1, 0), res)

    def test_limit_is_90(self):
        got = []; self.m.notify = lambda *a: "sent"; self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}; self.m.storage = lambda a, s, c=False: got.append((s, c)) or {}
        for pct in (89, 90, 95): self.m.disk = lambda p=None: (pct, 10); self.m.save({"daily": time.time()}); self.m.auto()
        self.assertEqual(got, [(True, False), (True, True), (True, True)])


class Containers(Base):
    def test_images(self):
        self.engine(images=[image("a"), image("b", tags=["app:1"]), image("c", digests=["db@sha256:1"]), image("d", age=0.5), image("e"), image("f", labels={"gc.keep": "1"}), image("1")],
                    containers=[{"Id": "c1", "Image": "sha256:" + "e" * 64, "Mounts": []}], refuse=["sha256:" + "1" * 64])
        self.assertEqual(self.m.step_images("docker", False, 86400)["count"], 2)
        r = self.m.step_images("docker", True, 86400); self.assertEqual(r["count"], 1, r)
        self.assertEqual([i["Id"][7] for i in json.loads(self.db.read_text())["images"]], list("bcdef1"))
        self.assertNotRegex(pathlib.Path(str(self.db) + ".log").read_text(), r"-f\b|--force|image prune|system prune|volume")

    def test_podman_unfinished_build(self):
        self.engine("podman", images=[image("a"), image("b")], external=["a" * 64])
        self.assertEqual(self.m.step_images("podman", False, 86400)["count"], 1)
        self.assertEqual(self.m.step_images("podman", True, 86400)["count"], 1)
        self.assertEqual([i["Id"][7] for i in json.loads(self.db.read_text())["images"]], ["a"])

    def test_unknown_date_and_down(self):
        i = image("a"); i["Created"] = "?"; self.engine(images=[i]); self.assertEqual(self.m.step_images("docker", True, 86400)["count"], 0)
        self.engine(down=True); self.assertTrue(self.m.step_images("docker", True, 86400)["failed"])

    def test_cache(self):
        self.engine(); self.assertEqual(self.m.step_cache(True, 86400, False)["bytes"], 1_500_000_000)
        log = pathlib.Path(str(self.db) + ".log").read_text(); self.assertIn("until=24h", log); self.assertNotIn(" -a", log)
        self.m.running = lambda p: True; self.assertIn("skipped", self.m.step_cache(True, 86400, True)["note"])


class Go(Base):
    def test_go(self):
        d = pathlib.Path(self.h, ".cache/go-build/ab"); d.mkdir(parents=True)
        old, new, odd = d / ("0" * 64 + "-d"), d / ("1" * 64 + "-a"), d / "notes.txt"
        for f in (old, new, odd): f.write_text("x")
        for f in (old, odd): os.utime(f, (OLD, OLD))
        self.assertEqual(self.m.step_go(False, 86400)["count"], 1); self.assertTrue(old.exists())
        self.assertEqual(self.m.step_go(True, 86400)["count"], 1); self.assertEqual([old.exists(), new.exists(), odd.exists()], [False, True, True])


class Detect(Base):
    def test_build_commands(self):
        for c in ("docker build -t x .", "docker compose -p a up -d --build", "docker buildx bake", "podman build .", "/usr/bin/buildah --root x build ."): self.assertRegex(c, self.m.BUILDING)
        for c in ("/usr/bin/dockerd -H fd://", "docker ps -a", "podman ps", "containerd-shim-runc-v2 -namespace moby"): self.assertNotRegex(c, self.m.BUILDING)

    def test_parent_shell_does_not_block(self):
        self.repo("group/inner"); p = subprocess.Popen(["sleep", "30"], cwd=self.h + "/group")
        try: self.assertEqual(self.m.step_folders(True)["count"], 1)
        finally: p.kill(); p.wait()


class Memory(Base):
    def test_idle_rule(self):
        f = self.m.idle_daemons; hz = os.sysconf("SC_CLK_TCK")
        self.assertEqual(f({"1:5": 100}, {"1:5": 101}, 1000), ["1:5"]); self.assertEqual(f({"1:5": 100}, {"1:5": 101}, 600), [])
        self.assertEqual(f({"1:5": 0}, {"1:5": 100 * hz}, 1000), []); self.assertEqual(f({"1:5": 1}, {"1:6": 1}, 1000), [])

    def fake(self, code="import time; time.sleep(60)"):
        p = subprocess.Popen([sys.executable, "-c", code, "org.gradle.launcher.daemon.bootstrap.GradleDaemon"], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); self.addCleanup(self.end, p); time.sleep(0.5); return p

    @staticmethod
    def end(p):
        try: os.killpg(p.pid, 9)  # also ends the children of the stand-in
        except OSError: pass
        p.wait()

    def test_stops_idle_only(self):
        idle = self.fake(); parent = self.fake("import subprocess,time; subprocess.Popen(['sleep','60']); time.sleep(60)")
        client = self.fake("import socket,time; a=socket.create_server(('127.0.0.1',0)); b=socket.create_connection(a.getsockname()); c=a.accept(); time.sleep(60)")
        other = subprocess.Popen(["sleep", "60"]); self.addCleanup(lambda: (other.kill(), other.wait()))
        mine = {str(p.pid) for p in (idle, parent, client)}; real = self.m.daemons
        self.m.daemons = lambda: {k: t for k, t in real().items() if k.split(":")[0] in mine}
        st = {}; self.assertEqual(self.m.step_memory(True, st)["count"], 0); st["daemons"]["t"] -= 1000
        self.assertEqual(self.m.step_memory(True, st)["count"], 1); time.sleep(0.5)
        self.assertIsNotNone(idle.poll()); self.assertIsNone(parent.poll()); self.assertIsNone(client.poll()); self.assertIsNone(other.poll())


class Auto(Base):
    def test_alert_and_failure_state(self):
        sent = []; self.m.notify = lambda *a: sent.append(a) or "sent"; self.m.disk = lambda p=None: (91, 10); self.m.storage = lambda a, s, c=False: {"x": {"count": 0, "bytes": 0, "failed": True}}
        self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}
        self.m.auto(); st = self.m.load(); self.assertEqual((sent[0][2], st["futile"], st["failed_steps"], st["band"]), ("critical", 1, ["x"], "critical"))
        self.assertEqual(stat.S_IMODE(os.stat(self.h + "/.local/state/gc-reclaim").st_mode), 0o700)

    def test_margin_after_cleanup(self):
        self.m.storage = lambda a, s, c=False: {}; self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}
        for after, band, alerts in ((79, "warning", 1), (78, "warning", 1), (77, "normal", 0)):
            sent = []; use = iter([(80, 10), (after, 10**10)]); self.m.notify = lambda *a: sent.append(a) or "sent"; self.m.disk = lambda p=None: next(use)
            self.m.save({"daily": time.time()}); self.m.auto()
            self.assertEqual((self.m.load()["band"], len(sent)), (band, alerts), after)

    def test_titles_leave_out_the_server(self):
        sent = []; self.m.notify = lambda *a: sent.append(a[0]) or "sent"; self.m.disk = lambda p=None: (91, 10**10)
        self.m.storage = lambda a, s, c=False: {}; self.m.step_memory = lambda a, s: {"count": 0}; self.m.biggest = lambda: "x 1 GB"
        fine = {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}; self.m.memory = lambda: fine
        self.m.auto(); self.m.auto()
        self.m.disk = lambda p=None: (60, 10**10); self.m.memory_short = lambda m: True
        self.m.save({"daily": time.time(), "short": 2}); self.m.auto()
        self.assertEqual(sent, ["Drive still 91% full after cleanup", "Drive 91% full", "Memory is short"])

    def test_passing_90_ends_the_wait(self):
        clock = [1e9]; use = [82]; runs = []; H = 3600
        self.m.time = types.SimpleNamespace(time=lambda: clock[0], localtime=lambda *a: types.SimpleNamespace(tm_hour=14), strftime=time.strftime)
        self.m.notify = lambda *a: "sent"; self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}
        self.m.disk = lambda p=None: (use[0], 10**10); self.m.storage = lambda a, s, c=False: runs.append((use[0], c)) or {}
        def check(pct, after=600): clock[0] += after; use[0] = pct; runs.clear(); self.m.auto(); return list(runs)
        self.m.save({"daily": clock[0], "band": "warning", "pressure": clock[0], "futile": 3})
        self.assertEqual(check(85), []); self.assertEqual(check(91), [(91, True)])           # at the next check, not hours later
        self.assertEqual(check(91), []); self.assertEqual(check(91, H), [])                  # nothing was gained, so 2 hours
        self.assertEqual(check(92, H), [(92, True)]); self.assertEqual(check(92, 2 * H), [])  # and then 4
        self.assertEqual(check(89), []); self.assertEqual(check(90), [(90, True)])           # passing 90 percent again ends that wait
        self.assertEqual(check(89), []); self.assertEqual(check(90), [])                     # but going back and forth stays hourly at most
        self.assertEqual(check(90, H), [(90, True)])
        self.assertEqual(check(85), []); self.assertEqual(check(85, 5 * H), [])              # below 90 the old waits still apply
        self.assertEqual(self.m.load()["full_futile"], 0); self.assertGreater(self.m.load()["futile"], 3)

    def test_quiet_when_healthy(self):
        self.m.notify = lambda *a: self.fail("alert"); self.m.disk = lambda p=None: (60, 10); self.m.storage = lambda a, s, c=False: self.fail("cleanup")
        self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}; self.m.save({"daily": time.time()}); self.m.auto()


if __name__ == "__main__": unittest.main(verbosity=1)
