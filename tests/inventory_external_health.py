import datetime as dt
import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_external_health import decide,observed,parse,canonical
class External(unittest.TestCase):
    def test_recovery(self):
        self.assertEqual(decide({},"unverified",None),("unverified",0,None))
        self.assertEqual(decide({"active":"fault"},"healthy","a"),("fault",1,"a"))
        self.assertEqual(decide({"active":"fault","healthy_samples":1,"last_healthy":"a"},"healthy","a"),("fault",1,"a"))
        self.assertEqual(decide({"active":"fault","healthy_samples":1,"last_healthy":"a"},"healthy","b"),("healthy",0,None))
    def test_scope_and_stale(self):
        now=dt.datetime.now(dt.timezone.utc)
        o={"schema":1,"slot":"home-server","evaluated_at":now.isoformat(),"state":"healthy"}
        e={"payload":o,"signature":"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"}
        self.assertEqual(parse(canonical(e),now)[0],o)
        with self.assertRaises(ValueError):parse(canonical(e),now+dt.timedelta(seconds=1201))
        self.assertEqual(observed({"watermark":o},dict(o,state="fault")),"unverified")
        self.assertEqual(observed({"watermark":o},o),"healthy")
        with self.assertRaises(ValueError):parse(canonical(dict(e,payload=dict(o,slot="vps-ecosystem"))),now)
if __name__=="__main__":unittest.main()
