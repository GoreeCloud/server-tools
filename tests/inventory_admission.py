import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_admission import evaluate,challenge
from inventory_signatures import challenge as signer_challenge
class Admission(unittest.TestCase):
    def test_exact_binding_and_fail_closed(self):
        now=dt.datetime.now(dt.timezone.utc)
        rows=[{"slot":s,"state":"fresh","observation":{"slot":s,"observed_at":now.isoformat()}} for s in ("home-server","vps-ecosystem")]
        marks={r["slot"]:{"observed_at":now.isoformat(),"digest":challenge(r["observation"])} for r in rows}
        self.assertEqual(challenge(rows[0]["observation"]),signer_challenge(rows[0]["observation"]))
        obj={"schema_version":1,"kind":"private-inventory-signature-status","evaluated_at":now.isoformat(),"aggregate_sha256":"a"*64,"hosts":[{"slot":r["slot"],"state":"signature_matched"} for r in rows],"all_signatures_matched":True,"watermarks":marks,"identity_attested":False,"access_authorized":False}
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"status.json"
            def put():
                p.write_text(json.dumps(obj));p.chmod(0o600)
            self.assertFalse(evaluate(p,rows,"a"*64,now)["admitted"])
            put();self.assertTrue(evaluate(p,rows,"a"*64,now)["admitted"])
            self.assertEqual(evaluate(p,rows,"b"*64,now)["state"],"aggregate_mismatch")
            self.assertEqual(evaluate(p,rows,"a"*64,now+dt.timedelta(seconds=1801))["state"],"stale_or_future")
            marks["home-server"]["digest"]="0"*64;put()
            self.assertEqual(evaluate(p,rows,"a"*64,now)["state"],"observation_mismatch")
            obj["all_signatures_matched"]=False;put()
            self.assertEqual(evaluate(p,rows,"a"*64,now)["state"],"incomplete")
            p.chmod(0o644);self.assertFalse(evaluate(p,rows,"a"*64,now)["admitted"])
if __name__=="__main__":unittest.main()
