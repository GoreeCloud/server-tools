"""Offline freshness and degraded-mode qualification."""
import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from inventory_status import evaluate
from server_inventory import collect_ucli
from server_inventory_test_fixture import fixture
class Status(unittest.TestCase):
    def test_states(self):
        now=dt.datetime(2026,12,11,tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/"current.json"
            self.assertEqual(evaluate(p,"home-server",now)["state"],"missing")
            for offset,expected in [(0,"fresh"),(-1801,"stale"),(61,"clock_error")]:
                p.write_text(json.dumps({"schema_version":1,"slot":"home-server","scope":"local_root_and_memory","identity_attested":False,"capacity_crosscheck":"matched","observed_at":(now+dt.timedelta(seconds=offset)).isoformat()}))
                p.chmod(0o600)
                self.assertEqual(evaluate(p,"home-server",now)["state"],expected)
                self.assertEqual(evaluate(p,"vps-ecosystem",now)["state"],"invalid")
            p.chmod(0o644)
            self.assertEqual(evaluate(p,"home-server",now)["state"],"invalid")
    def test_ucli_only(self):
        def read(exe,*args):
            if args == ("system","disk","/"):
                return {"total_bytes":100,"used_bytes":40,"free_bytes":50}
            return fixture(exe,*args)
        obj=collect_ucli("/ucli","vps-ecosystem",read)
        self.assertEqual(obj["capacity_crosscheck"],"not_available")
        self.assertFalse(obj["identity_attested"])
        self.assertEqual(obj["root_use_percent"],45)
        with self.assertRaises(ValueError):
            collect_ucli("/ucli","../invalid",read)
if __name__=="__main__":
    unittest.main()
