"""Isolated checks for gc-emulator. Uses a made-up process list and records commands instead of running them."""
import importlib.machinery, importlib.util, os, pathlib, sys, tempfile, types, unittest
from unittest import mock

SRC = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "tools", "gc_emulator.py")


class Emulators(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.root = pathlib.Path(t.name)
        loader = importlib.machinery.SourceFileLoader("gc_emulator", SRC); spec = importlib.util.spec_from_loader("gc_emulator", loader)
        sys.dont_write_bytecode = True; self.m = importlib.util.module_from_spec(spec); loader.exec_module(self.m)
        self.m.PROC = str(self.root / "proc"); (self.root / "proc").mkdir(); self.free(8000)
        sdk = self.root / "sdk/emulator"; sdk.mkdir(parents=True); (sdk / "emulator").write_text("#!/bin/sh\n"); (sdk / "emulator").chmod(0o700)
        self.calls, self.result = [], types.SimpleNamespace(returncode=0, stdout="", stderr="")
        self.m.run = lambda *c: self.calls.append(c) or self.result
        e = mock.patch.dict(os.environ, {"ANDROID_HOME": str(self.root / "sdk"), "XDG_RUNTIME_DIR": str(self.root)}); e.start(); self.addCleanup(e.stop)
        s = mock.patch.object(self.m.socket.socket, "connect_ex", lambda *_: 111); s.start(); self.addCleanup(s.stop)

    def free(self, mb): (self.root / "proc/meminfo").write_text(f"MemTotal: 9000000 kB\nMemAvailable:  {mb * 1024} kB\n")

    def process(self, pid, *words, group="app.service", parent=1, rss=100):
        d = self.root / "proc" / str(pid); d.mkdir()
        (d / "cmdline").write_text("\0".join(words) + "\0"); (d / "cgroup").write_text(f"0::/user.slice/app.slice/{group}\n")
        (d / "status").write_text(f"PPid:\t{parent}\nVmRSS:\t{rss * 1024} kB\n"); (d / "oom_score_adj").write_text("200")

    def go(self, *words):
        with mock.patch.object(sys, "argv", ["gc-emulator", *words]), mock.patch("builtins.print"): return self.m.main()

    def refused(self, *words, says=""):
        with self.assertRaises(SystemExit) as e: self.go(*words)
        self.assertIn(says, str(e.exception)); self.assertEqual(self.calls, [])

    def test_start_sets_its_own_limit(self):
        self.go("start", "Spaces_QA", "--port", "5590", "--", "-no-window")
        c = self.calls[0]
        self.assertEqual(c[0], "systemd-run")
        for word in ("--unit=gc-emulator-5590", "MemoryMax=3584M", "MemorySwapMax=512M", "OOMScoreAdjust=900"): self.assertIn(word, c)
        self.assertEqual(c[-7:], ("-avd", "Spaces_QA", "-port", "5590", "-memory", "2048", "-no-window"))

    def test_start_needs_room_for_the_server(self):
        self.free(3584 + 1536); self.go("start", "a", "--port", "5590"); self.calls.clear()
        self.free(3584 + 1535); self.refused("start", "a", "--port", "5590", says="1 MB more")

    def test_memory_promised_to_others_counts(self):
        self.process(10, "/sdk/qemu-system-x86_64-headless", "-avd", "b", "-memory", "2048", rss=584)
        self.free(3584 + 1536 + 2999); self.refused("start", "a", "--port", "5590", says="1 MB more")

    def test_unknown_memory_starts_nothing(self):
        (self.root / "proc/meminfo").write_text(""); self.refused("start", "a", "--port", "5590", says="unknown")

    def test_bad_requests(self):
        for words in (("a/b", "--port", "5590"), ("a", "--port", "5591"), ("a", "--port", "22"), ("a", "--port", "5590", "--memory", "99999"), ("a", "--port", "5590", "--", "-memory", "9000")):
            self.refused("start", *words, says="gc-emulator:")

    def test_protect_moves_the_whole_family_once(self):
        self.process(10, "/sdk/qemu-system-x86_64", "-avd", "b", "-port", "5568", "-memory", "3000", group="commander.service")
        self.process(11, "crashpad_handler", parent=10); self.process(12, "helper", parent=11); self.process(13, "bash")
        self.process(20, "/sdk/qemu-system-x86_64", "-avd", "c", group="gc-emulator-5590.service")
        self.process(30, "grep", "-avd", "qemu-system-x86_64")
        self.assertEqual(self.go("protect"), 0)
        self.assertEqual(len(self.calls), 1); c = self.calls[0]; at = c.index("au")
        self.assertEqual(c[at + 1:at + 5], ("3", "10", "11", "12")); self.assertIn("gc-emulator-pid-10.scope", c)
        self.assertEqual(c[c.index("MemoryMax") + 2], str((3000 + 1536) * 1024 * 1024))
        self.assertEqual([(self.root / "proc" / p / "oom_score_adj").read_text() for p in ("10", "12", "13", "20")], ["900", "900", "200", "200"])

    def test_protect_never_sets_a_limit_below_what_is_in_use(self):
        self.process(10, "qemu-system-x86_64", "-avd", "b", rss=5000); self.go("protect")
        self.assertEqual(self.calls[0][self.calls[0].index("MemoryMax") + 2], str((5000 + 1536) * 1024 * 1024))

    def test_a_similar_group_name_is_no_protection(self):
        self.process(10, "qemu-system-x86_64", "-avd", "b", group="gc-emulator-other.service"); self.process(11, "qemu-system-x86_64", "-avd", "c", group="gc-emulator-pid-11.scope")
        self.assertEqual([e["limited"] for e in self.m.emulators()], [False, True])

    def test_protect_reports_a_failure(self):
        self.process(10, "qemu-system-x86_64", "-avd", "b"); self.result.returncode, self.result.stderr = 1, "no"
        self.assertEqual(self.go("protect"), 1); self.assertEqual((self.root / "proc/10/oom_score_adj").read_text(), "200")

    def test_other_accounts_are_left_alone(self):
        self.process(10, "qemu-system-x86_64", "-avd", "b")
        with mock.patch.object(self.m.os, "getuid", lambda: 999999): self.assertEqual(self.m.emulators(), [])


if __name__ == "__main__": unittest.main(verbosity=1)
