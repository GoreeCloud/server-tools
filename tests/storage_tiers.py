"""Synthetic qualification of the storage tier collector. No real drive is used."""
import base64
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import storage_tiers as st

BINARY = sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else None
HOSTS, TIERS = ["host-one", "host-two"], ["Archives", "Receipts"]
DRIVE = "aaaaaaaa-2222-4333-8444-555555555555"


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="gc-storage-tiers-")
        self.addCleanup(t.cleanup)
        self.top = Path(t.name).resolve()
        self.mount, self.state = self.top / "drive", self.top / "state"
        self.root = self.mount / "Shared Files" / "Servers"
        for host in HOSTS:
            for tier in TIERS:
                (self.root / host / tier).mkdir(parents=True)
        self.state.mkdir()
        self.file(self.root / "host-one" / "Archives" / "data", b"abc")
        (self.root / "host-one" / "extra").mkdir()
        self.key = self.state / "key.pem"
        self.config = {"schema": st.CONFIG_SCHEMA, "mount": str(self.mount), "uuid": DRIVE,
                       "root": ["Shared Files", "Servers"], "hosts": HOSTS, "tiers": TIERS, "state": str(self.state),
                       "publish": {"host": "host-two", "tier": "Receipts", "file": "status.json", "key": str(self.key),
                                   "issuer": "test-issuer", "audience": "test-audience"}}
        self.device = self.mount.stat().st_dev

    def file(self, path, data, mode=0o600):
        path.write_bytes(data)
        path.chmod(mode)

    def refused(self, reason, function, *args, **kwargs):
        with self.assertRaises(st.Refusal) as caught:
            function(*args, **kwargs)
        self.assertEqual(str(caught.exception), reason)

    def admitted(self):
        return mock.patch.object(st, "admit", return_value=self.device)

    def run_once(self, send=True):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = st.run(self.config, send)
        return code, out.getvalue(), err.getvalue()


class Configuration(Base):
    def load(self, value, mode=0o600):
        path = self.top / "config.json"
        self.file(path, (value if isinstance(value, str) else json.dumps(value)).encode(), mode)
        return st.load_config(path)

    def test_valid(self):
        self.assertEqual(self.load(self.config), self.config)
        self.assertIsNone(self.load({**self.config, "publish": None})["publish"])

    def test_refusals(self):
        for reason, change in (("config_fields", {"extra": 1}), ("config_fields", {"schema": "x"}),
                               ("config_drive", {"mount": "/"}), ("config_drive", {"uuid": "sda1"}),
                               ("config_drive", {"uuid": DRIVE + "\n"}), ("config_path", {"mount": "relative"}),
                               ("config_path", {"state": "/a/../b"}), ("config_root", {"root": [".."]}),
                               ("config_root", {"root": ["a/b"]}), ("config_hosts", {"hosts": []}),
                               ("config_hosts", {"hosts": ["a", "a"]}), ("config_hosts", {"hosts": "ab"}),
                               ("config_tiers", {"tiers": [st.OTHER]}), ("config_tiers", {"tiers": [1]})):
            with self.subTest(change=change):
                self.refused(reason, self.load, {**self.config, **change})
        for change in ({"host": "other"}, {"tier": "other"}, {"file": "../x"}, {"key": "relative"}, {"issuer": ""}):
            with self.subTest(publish=change):
                self.refused("config_publish", self.load, {**self.config, "publish": {**self.config["publish"], **change}})
        self.refused("private_file", self.load, self.config, 0o644)
        self.refused("duplicate_key", self.load, '{"schema":1,"schema":2}')
        self.refused("invalid_json", self.load, "{")
        self.refused("config_unavailable", st.load_config, self.top / "absent")


class Admission(Base):
    def attempt(self, here=None, everywhere=None, device_error=None):
        good = {"source": "/dev/test", "target": str(self.mount), "fstype": "ext4", "fsroot": "/",
                "options": "rw,nosuid,nodev,noexec,relatime"}
        self.good = good
        here = [good] if here is None else here
        everywhere = here if everywhere is None else everywhere
        real = os.stat

        def other_root(path, *a, **k):
            s = real(path, *a, **k)
            return mock.Mock(st_dev=s.st_dev + 1) if path == "/" else s
        with mock.patch.object(st, "block_device", return_value=Path("/dev/test"), side_effect=device_error), \
                mock.patch.object(st, "mounts", side_effect=lambda o, v: here if o == "-M" else everywhere), \
                mock.patch.object(st.os, "stat", other_root):
            return st.admit(self.config)

    def test_enrolled_drive(self):
        self.assertEqual(self.attempt(), self.device)

    def test_refusals(self):
        self.attempt()
        for reason, change in (("mount_identity", {"source": "/dev/other"}), ("mount_identity", {"fsroot": "/sub"}),
                               ("mount_identity", {"fstype": "ntfs"}), ("mount_identity", {"target": "/other"}),
                               ("mount_options", {"options": "rw,nosuid,nodev"})):
            with self.subTest(change=change):
                self.refused(reason, self.attempt, [{**self.good, **change}])
        self.refused("mount_identity", self.attempt, [])
        self.refused("mount_identity", self.attempt, [self.good, self.good])
        self.refused("mount_identity", self.attempt, [self.good], [self.good, {**self.good, "target": "/second"}])
        self.refused("drive_unavailable", self.attempt, device_error=FileNotFoundError())
        self.mount.chmod(0o755)
        self.refused("private_directory", self.attempt)

    def test_absent_or_wrong_filesystem(self):
        self.refused("drive_unavailable", st.admit, self.config)
        done = subprocess.CompletedProcess([], 0, f"{DRIVE} xfs\n", "")
        with mock.patch.object(st, "command", return_value=done), mock.patch.object(st.stat, "S_ISBLK", return_value=True), \
                mock.patch.object(st.Path, "resolve", return_value=self.mount):
            self.refused("drive_identity", st.block_device, DRIVE)

    def test_nested_mount(self):
        line = "1 2 8:1 / {} rw - ext4 /dev/x rw"
        st.no_nested_mounts("/drive/Shared Files", line.format("/drive") + "\n" + line.format("/drive/Shared\\040Files2"))
        for target in ("/drive/Shared\\040Files", "/drive/Shared\\040Files/inner"):
            self.refused("nested_mount", st.no_nested_mounts, "/drive/Shared Files", line.format(target))


class Measurement(Base):
    def collect(self, **kwargs):
        fd = os.open(self.root, st.DIRECTORY)
        try:
            return st.collect(fd, kwargs.pop("device", self.device), HOSTS, TIERS, **kwargs)
        finally:
            os.close(fd)

    def test_totals(self):
        data, entries = self.collect()
        self.assertEqual((data["host-one"]["Archives"]["files"], data["host-one"]["Archives"]["logical_bytes"]), (1, 3))
        self.assertEqual(data["host-one"][st.OTHER]["dirs"], 1)
        self.assertEqual(entries, 6)
        self.assertNotIn("data", json.dumps(data).replace("data\"", ""))

    def test_refusals(self):
        archives = self.root / "host-one" / "Archives"
        self.refused("inventory_limit", self.collect, limit=2)
        self.refused("identity_or_permissions", self.collect, device=self.device + 1)
        (archives / "link").symlink_to(archives / "data")
        self.refused("unsupported_entry", self.collect)
        (archives / "link").unlink()
        os.mkfifo(archives / "pipe", 0o600)
        self.refused("unsupported_entry", self.collect)
        (archives / "pipe").unlink()
        os.link(archives / "data", archives / "second")
        self.refused("hardlink", self.collect)
        (archives / "second").unlink()
        (archives / "data").chmod(0o644)
        self.refused("identity_or_permissions", self.collect)
        (archives / "data").chmod(0o600)
        (self.root / "host-two" / "Receipts").rmdir()
        self.refused("missing_tier", self.collect)
        self.file(self.root / "host-two" / "Receipts", b"")
        self.refused("tier_not_directory", self.collect)

    def test_change_during_measurement(self):
        real, archives = st.os.scandir, self.root / "host-one" / "Archives"

        def meddle(fd):
            if os.fstat(fd).st_ino == archives.stat().st_ino:
                self.file(archives / "late", b"x")
            return real(fd)
        with mock.patch.object(st.os, "scandir", meddle):
            self.refused("inventory_drift", self.collect)

    def test_no_descriptor_leak(self):
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(5):
            os.close(st.open_root(self.config, self.device))
            with self.assertRaises(OSError):
                st.open_root(self.config, self.device, ("absent",))
            self.refused("mount_changed", st.open_root, self.config, self.device + 1)
        (self.root / "host-one").chmod(0o755)
        self.refused("identity_or_permissions", st.open_root, self.config, self.device, ("host-one",))
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


class History(Base):
    def sample(self, at, size=0, free=90, total=100):
        tiers = {h: {t: dict.fromkeys(st.METRICS, 0) for t in (*TIERS, st.OTHER)} for h in HOSTS}
        tiers["host-one"]["Archives"].update(files=1, logical_bytes=size, allocated_bytes=size)
        return {"at": at, "status": "observed", "total": total, "free": free, "entries": 1, "tiers": tiers}

    def advance(self, old, new, **kwargs):
        return st.advance(old, new, HOSTS, TIERS, **kwargs)

    def test_order_and_retention(self):
        a, b, unknown = self.sample(100), self.sample(200, 10, 80), {"at": 300, "status": "unknown"}
        self.assertEqual(self.advance([a], b), [a, b])
        self.assertEqual(self.advance([a, b], b), [a, b])
        self.assertEqual(self.advance([a, b], unknown, limit=2), [b, unknown])
        self.refused("history_clock_rollback", self.advance, [a, b], a)
        self.refused("history_conflict", self.advance, [a, b], self.sample(200, 11))
        self.refused("history_order", self.advance, [b, a], unknown)

    def test_trend(self):
        a, b = self.sample(100), self.sample(200, 10, 80)
        t = st.trend([a, b])
        self.assertEqual((t["volume_available_delta_bytes"], t["tiers"]["host-one"]["Archives"]["allocated_bytes"]), (-10, 10))
        self.assertEqual(st.trend([a])["status"], "insufficient_samples")
        self.assertEqual(st.trend([a, {"at": 200, "status": "unknown"}])["status"], "observation_gap")
        self.assertEqual(st.trend([a, self.sample(1901)])["status"], "observation_gap")
        self.assertEqual(st.trend([a, self.sample(200, total=101)])["status"], "capacity_changed")

    def test_sample_refusals(self):
        for reason, change in (("history_count", {"entries": 2}), ("history_sample", {"entries": True}),
                               ("history_sample", {"free": 101}), ("history_sample", {"total": 0}),
                               ("history_scope", {"tiers": {}}), ("history_sample", {"extra": 1})):
            with self.subTest(change=change):
                self.refused(reason, st.check_sample, {**self.sample(1), **change}, HOSTS, TIERS)
        bad = copy.deepcopy(self.sample(1))
        bad["tiers"]["host-one"]["Archives"]["files"] = -1
        self.refused("history_sample", st.check_sample, bad, HOSTS, TIERS)


class EndToEnd(Base):
    def setUp(self):
        super().setUp()
        subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)], check=True,
                       capture_output=True, timeout=10)
        self.key.chmod(0o600)
        self.destination = self.root / "host-two" / "Receipts" / "status.json"

    def verified_payload(self):
        """Read the published file the way an independent receiver would."""
        raw = self.destination.read_bytes()
        self.assertEqual(len(raw), st.STATUS_SIZE)
        envelope = json.loads(raw)
        self.assertEqual(set(envelope), {"payload", "signature"})
        body, signature, public = self.top / "body", self.top / "signature", self.top / "public.pem"
        body.write_bytes(base64.b64decode(envelope["payload"], validate=True))
        signature.write_bytes(base64.b64decode(envelope["signature"], validate=True))
        subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(public)], check=True,
                       capture_output=True, timeout=10)
        verify = ["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public), "-in", str(body),
                  "-sigfile", str(signature)]
        self.assertEqual(subprocess.run(verify, capture_output=True, timeout=10).returncode, 0)
        payload = json.loads(body.read_bytes())
        body.write_bytes(body.read_bytes() + b" ")
        self.assertNotEqual(subprocess.run(verify, capture_output=True, timeout=10).returncode, 0)
        return payload

    def test_observe_record_and_publish(self):
        with self.admitted():
            code, out, err = self.run_once()
        self.assertEqual((code, err), (0, ""))
        payload = self.verified_payload()
        self.assertEqual(set(payload), {"schema", "issuer", "audience", "at", "tier_status", "root_df_percent"})
        self.assertEqual((payload["schema"], payload["issuer"], payload["audience"], payload["tier_status"]),
                         (st.STATUS_SCHEMA, "test-issuer", "test-audience", "observed"))
        report = json.loads((self.state / "latest.json").read_text())
        self.assertEqual((report["status"], report["entries"]), ("observed", 6))
        for name in ("latest.json", "history.json", "observe.lock"):
            self.assertEqual((self.state / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(os.listdir(self.state)), ["history.json", "key.pem", "latest.json", "observe.lock"])
        self.assertEqual(os.listdir(self.destination.parent), ["status.json"])

    def test_missing_drive_is_recorded_as_unknown(self):
        with self.admitted():
            self.run_once()
        time.sleep(1.1)
        code, out, err = self.run_once()
        self.assertEqual(code, 1)
        self.assertIn("unknown drive_unavailable", out)
        self.assertIn("status unavailable: drive_unavailable", err)
        self.assertNotIn(str(self.top), out + err)
        history = json.loads((self.state / "history.json").read_text())
        self.assertEqual([s["status"] for s in history["samples"]], ["observed", "unknown"])

    def test_failed_measurement_publishes_unknown_at_the_same_size(self):
        (self.root / "host-one" / "Archives" / "link").symlink_to("/")
        with self.admitted():
            code, out, _ = self.run_once()
        self.assertEqual(code, 1)
        self.assertIn("unsupported_entry", out)
        self.assertEqual(self.verified_payload()["tier_status"], "unknown")

    def test_damaged_history_is_kept_and_reported(self):
        damaged = b'{"schema":"goreecloud.shared-storage.history.v1","samples":[],"trend":{},"x":1}'
        self.file(self.state / "history.json", damaged)
        with self.admitted():
            code, _, err = self.run_once()
        self.assertEqual(code, 1)
        self.assertIn("history_schema", err)
        self.assertEqual((self.state / "history.json").read_bytes(), damaged)
        self.assertEqual(self.verified_payload()["tier_status"], "unknown")

    def test_tampered_trend_is_refused(self):
        with self.admitted():
            self.run_once()
            history = json.loads((self.state / "history.json").read_text())
            history["trend"] = {"status": "comparison_only"}
            self.file(self.state / "history.json", json.dumps(history).encode())
            time.sleep(1.1)
            self.assertIn("history_trend", self.run_once()[2])

    def test_no_publish_and_single_writer(self):
        with self.admitted():
            self.assertEqual(self.run_once(send=False)[0], 0)
            self.assertFalse(self.destination.exists())
            with open(self.state / "observe.lock") as lock:
                st.fcntl.flock(lock, st.fcntl.LOCK_EX)
                self.refused("already_running", self.run_once)

    def test_unsafe_key_or_destination(self):
        self.key.chmod(0o644)
        with self.admitted():
            self.assertIn("signing_key", self.run_once()[2])
        self.key.chmod(0o600)
        self.destination.symlink_to(self.top / "elsewhere")
        with self.admitted():
            self.assertIn("status unavailable", self.run_once()[2])
        self.assertFalse((self.top / "elsewhere").exists())

    @unittest.skipUnless(BINARY, "gc-server binary not supplied")
    def test_growth_command_reads_collector_history(self):
        with self.admitted():
            self.run_once()
            time.sleep(1.1)
            self.file(self.root / "host-one" / "Archives" / "more", b"x" * 9000)
            self.run_once()
        r = subprocess.run([str(Path(BINARY).resolve()), "storage", "growth", str(self.state)], capture_output=True, text=True,
                           timeout=20)
        self.assertEqual(r.returncode, 0, r.stdout)
        window = json.loads(r.stdout)["windows"][0]
        self.assertEqual(window["status"], "compared")
        # The first run's own status file is measured by the second run.
        self.assertEqual([(t["host"], t["tier"], t["files_change"], t["logical_bytes_change"]) for t in window["changed_tiers"]
                          if t["files_change"]],
                         [("host-one", "Archives", 1, 9000), ("host-two", "Receipts", 1, st.STATUS_SIZE)])


class CommandLine(Base):
    def test_isolated_start_and_fixed_errors(self):
        tool = Path(st.__file__)
        r = subprocess.run([sys.executable, "-I", "-B", str(tool), "--config", str(self.top / "absent")], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (1, "", "storage tier observation refused: config_unavailable\n"))
        path = self.top / "config.json"
        self.file(path, json.dumps(self.config).encode())
        r = subprocess.run([sys.executable, "-I", "-B", str(tool), "--config", str(path), "--check-config"], capture_output=True,
                           text=True, timeout=20)
        self.assertEqual((r.returncode, r.stderr), (1, "storage tier observation refused: drive_unavailable\n"))


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
