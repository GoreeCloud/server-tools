"""Synthetic journal and drift tests."""
import datetime as dt
import json
import tempfile
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_journal import update,changes,CAP
from inventory_exchange import validate
from server_inventory import collect_ucli
from server_inventory_test_fixture import fixture
def probe(exe,*args):
    return {"total_bytes":100,"used_bytes":40,"free_bytes":50} if args==("system","disk","/") else fixture(exe,*args)
def report(at):
    hosts=[]
    for slot in ("home-server","vps-ecosystem"):
        x=collect_ucli("/ucli",slot,probe);x.update(observed_at=at.isoformat(),capacity_crosscheck="matched")
        hosts.append({"slot":slot,"state":"fresh","observation":x})
    return {"schema_version":1,"kind":"private-fleet-inventory","evaluated_at":at.isoformat(),"identity_attested":False,"hosts":hosts,
            "toolchain":{"schema_version":1,"scope":"home-server-local-readiness-and-fleet-observations","production_authentication_verified":False,"production_browser_workflows_verified":False,"remote_execution_authorized":False,"probes":[{"tool":t,"state":"verified_local_preview"} for t in ("server-tools","ucli-tools","headless","passwordless")]}}
class Journal(unittest.TestCase):
    def test_idempotence_drift_and_stale(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"input.json";h=Path(t)/"journal.json";now=dt.datetime.now(dt.timezone.utc)
            def put(x):
                p.write_text(json.dumps(x));p.chmod(0o600)
            put(report(now))
            self.assertEqual(len(update(p,h,now)["entries"]),1)
            self.assertEqual(len(update(p,h,now)["entries"]),1)
            later=now+dt.timedelta(seconds=1)
            x=report(later);x["hosts"][0]["observation"]["logical_cpus"]=4;put(x)
            self.assertIn("home-server:logical_cpus",update(p,h,later)["entries"][-1]["changes"])
            stale=update(p,h,later+dt.timedelta(seconds=1801))
            self.assertFalse(stale["publication_preview"]["report_fresh"])
            self.assertFalse(stale["publication_preview"]["canonical_write_performed"])
    def test_rollback_and_arithmetic(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"input.json";h=Path(t)/"journal.json";now=dt.datetime.now(dt.timezone.utc)
            def put(x):p.write_text(json.dumps(x));p.chmod(0o600)
            put(report(now));update(p,h,now);before=h.read_bytes()
            put(report(now-dt.timedelta(seconds=1)))
            with self.assertRaises(ValueError):update(p,h,now)
            x=report(now);x["hosts"][0]["observation"]["root_use_percent"]=99;put(x)
            with self.assertRaises(ValueError):update(p,h,now)
            self.assertEqual(h.read_bytes(),before)
    def test_bound(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"input.json";h=Path(t)/"journal.json";now=dt.datetime.now(dt.timezone.utc)
            for i in range(CAP+2):
                at=now-dt.timedelta(seconds=CAP+2-i)
                p.write_text(json.dumps(report(at)));p.chmod(0o600)
                x=update(p,h,now)
            self.assertEqual(len(x["entries"]),CAP)
if __name__=="__main__":unittest.main()
