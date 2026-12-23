"""Offline checks for integration trust boundaries."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_toolchain import pinned, read_aggregate, probe, passwordless_probe, headless_probe
class Toolchain(unittest.TestCase):
    def test_pin_and_passwordless_scope(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"bin";p.write_bytes(b"fixture");p.chmod(0o500)
            sha=hashlib.sha256(b"fixture").hexdigest()
            self.assertEqual(pinned(p,sha),str(p))
            with self.assertRaises(ValueError): pinned(p,"0"*64)
            def read(b,args,**kwargs):
                if args[-1]=="status": return {"schema":1,"authentication":"not_implemented","host_mutation":False}
                return {"schema":1,"scope":"fixed_path_metadata_only","usable_or_trusted":False}
            self.assertFalse(passwordless_probe(p,sha,read)["access_authorized"])
            self.assertEqual(probe("passwordless",lambda:passwordless_probe(p,"0"*64,read))["state"],"unavailable_or_invalid")
    def test_browser_deadlines_are_ordered(self):
        seen={}
        def read(binary,args,cwd=None,timeout=None):
            seen.update(args=args,timeout=timeout);raise ValueError("stop")
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"tool";p.write_bytes(b"fixture");p.chmod(0o700)
            with self.assertRaises(ValueError):
                headless_probe(str(p),hashlib.sha256(b"fixture").hexdigest(),t,read)
        worker=int(seen["args"][seen["args"].index("--timeout")+1].removesuffix("s"))
        self.assertIn("--isolated",seen["args"])
        self.assertLess(worker,45)
        self.assertGreaterEqual(seen["timeout"],worker+5)
    def test_headless_refuses_nonisolated(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"bin";p.write_bytes(b"fixture");p.chmod(0o500)
            sha=hashlib.sha256(b"fixture").hexdigest()
            with self.assertRaises(ValueError):
                headless_probe(p,sha,t,lambda *a,**k:{"scope":"fixed-fixture-only","state":"verified"})
    def test_wrong_enrollment_and_private_mode(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"aggregate.json";now=dt.datetime.now(dt.timezone.utc)
            p.write_text(json.dumps({"schema_version":1,"kind":"private-fleet-inventory","evaluated_at":now.isoformat(),"hosts":[]}))
            p.chmod(0o600)
            with self.assertRaises(ValueError): read_aggregate(p,now)
            p.chmod(0o644)
            with self.assertRaises(ValueError): read_aggregate(p,now)
if __name__=="__main__": unittest.main()
