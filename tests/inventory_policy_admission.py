import datetime as dt
import json
import sys
import tempfile
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_admission import evaluate,expectation,challenge
from inventory_journal import update
import importlib.util
spec=importlib.util.spec_from_file_location('journal_fixture',Path(__file__).with_name('inventory_journal.py'))
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
report=fixture.report
from inventory_health import assess
class PolicyAdmission(unittest.TestCase):
    def test_expected_policy(self):
        with self.assertRaises(ValueError):expectation(1,None)
        with self.assertRaises(ValueError):expectation(True,"a"*64)
        self.assertIsNone(expectation())
    def test_consumer_cutover(self):
        now=dt.datetime.now(dt.timezone.utc)
        a=expectation(1,"1"*64);b=expectation(2,"2"*64)
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);status=root/"fleet-signatures-current.json";r=root/"fleet-toolchain-current.json";j=root/"fleet-journal.json"
            def put(path,obj):
                path.write_text(json.dumps(obj));path.chmod(0o600)
            doc=report(now);rows=doc["hosts"]
            s={"schema_version":1,"kind":"private-inventory-signature-status","evaluated_at":now.isoformat(),"aggregate_sha256":"a"*64,"hosts":[{"slot":x["slot"],"state":"signature_matched"} for x in rows],"all_signatures_matched":True,"identity_attested":False,"access_authorized":False,"watermarks":{x["slot"]:{"observed_at":x["observation"]["observed_at"],"digest":challenge(x["observation"])} for x in rows},"trust_policy":a}
            put(status,s)
            evidence=evaluate(status,rows,"a"*64,now,a);self.assertTrue(evidence["admitted"])
            self.assertEqual(evaluate(status,rows,"a"*64,now,b)["state"],"policy_mismatch")
            self.assertFalse(evaluate(status,rows,"a"*64,now)["admitted"])
            doc["toolchain"].update(aggregate_sha256="a"*64,signature_admission=evidence,local_readiness_complete=True)
            put(r,doc)
            self.assertTrue(update(r,j,now,status,a)["publication_preview"]["signature_admitted"])
            self.assertEqual(assess(root,now,a)["issues"],[])
            q=update(r,j,now,status,b)["publication_preview"]
            self.assertFalse(q["signature_admitted"])
            self.assertTrue(all(set(x)=={"slot","state"} for x in q["hosts"]))
            self.assertIn("signature_not_admitted",assess(root,now,b)["issues"])
            s["trust_policy"]=b;put(status,s)
            self.assertTrue(evaluate(status,rows,"a"*64,now,b)["admitted"])
            self.assertFalse(update(r,j,now,status,b)["publication_preview"]["signature_admitted"])
if __name__=="__main__":unittest.main()
