import datetime as dt
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_signatures import challenge,classify,parse,canonical,envelope
from server_inventory import collect_ucli
from server_inventory_test_fixture import fixture
def probe(exe,*args):
    return {"total_bytes":100,"used_bytes":40,"free_bytes":50} if args==("system","disk","/") else fixture(exe,*args)
class Signatures(unittest.TestCase):
    def test_domain_and_scope(self):
        x=collect_ucli("/ucli","home-server",probe)
        sig="-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
        self.assertEqual(parse(canonical(envelope(x,sig)),"home-server"),(x,sig))
        with self.assertRaises(ValueError):parse(canonical(envelope(x,sig)),"vps-ecosystem")
        y=dict(x,logical_cpus=4)
        self.assertNotEqual(challenge(x),challenge(y))
    def test_watermark_and_freshness(self):
        x=collect_ucli("/ucli","home-server",probe)
        t=dt.datetime.now(dt.timezone.utc)
        prior={"observed_at":x["observed_at"],"digest":challenge(x)}
        self.assertEqual(classify(x,x,prior,t),"signature_matched")
        self.assertEqual(classify(dict(x,logical_cpus=4),x,prior,t),"rollback_or_mutation")
        self.assertEqual(classify(x,x,prior,t+dt.timedelta(seconds=1801)),"stale_or_future")
        self.assertEqual(classify(x,{},None,t),"aggregate_mismatch")
if __name__=="__main__":unittest.main()
