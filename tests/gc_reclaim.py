"""Isolated checks for gc-reclaim. Uses a temporary home and stand-in container engines; never touches real data."""
import importlib.machinery, importlib.util, json, os, pathlib, stat, subprocess, sys, tempfile, time, unittest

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
        sent = []; self.m.notify = lambda *a: sent.append(a) or "sent"; self.m.disk = lambda p=None: (91, 10); self.m.storage = lambda a, s: {"x": {"count": 0, "bytes": 0, "failed": True}}
        self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}
        self.m.auto(); st = self.m.load(); self.assertEqual((sent[0][2], st["futile"], st["failed_steps"], st["band"]), ("critical", 1, ["x"], "critical"))
        self.assertEqual(stat.S_IMODE(os.stat(self.h + "/.local/state/gc-reclaim").st_mode), 0o700)

    def test_margin_after_cleanup(self):
        self.m.storage = lambda a, s: {}; self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}
        for after, band, alerts in ((79, "warning", 1), (78, "warning", 1), (77, "normal", 0)):
            sent = []; use = iter([(80, 10), (after, 10**10)]); self.m.notify = lambda *a: sent.append(a) or "sent"; self.m.disk = lambda p=None: next(use)
            self.m.save({"daily": time.time()}); self.m.auto()
            self.assertEqual((self.m.load()["band"], len(sent)), (band, alerts), after)

    def test_titles_leave_out_the_server(self):
        sent = []; self.m.notify = lambda *a: sent.append(a[0]) or "sent"; self.m.disk = lambda p=None: (91, 10**10)
        self.m.storage = lambda a, s: {}; self.m.step_memory = lambda a, s: {"count": 0}; self.m.biggest = lambda: "x 1 GB"
        fine = {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}; self.m.memory = lambda: fine
        self.m.auto(); self.m.auto()
        self.m.disk = lambda p=None: (60, 10**10); self.m.memory_short = lambda m: True
        self.m.save({"daily": time.time(), "short": 2}); self.m.auto()
        self.assertEqual(sent, ["Drive still 91% full after cleanup", "Drive 91% full", "Memory is short"])

    def test_quiet_when_healthy(self):
        self.m.notify = lambda *a: self.fail("alert"); self.m.disk = lambda p=None: (60, 10); self.m.storage = lambda a, s: self.fail("cleanup")
        self.m.memory = lambda: {"available_pct": 50, "swap_pct": 0, "stall_pct": 0}; self.m.save({"daily": time.time()}); self.m.auto()


if __name__ == "__main__": unittest.main(verbosity=1)
