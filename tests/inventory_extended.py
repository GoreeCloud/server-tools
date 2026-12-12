import datetime as dt
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_extended import validate,challenge,number,version
class Extended(unittest.TestCase):
    def test_scope_and_freshness(self):
        t=dt.datetime.now(dt.timezone.utc)
        o={"schema":1,"kind":"extended-inventory-preview","slot":"home-server","observed_at":t.isoformat(),"identity_attested":False,"sections":{x:{"state":"unavailable_or_invalid"} for x in ("hardware","packages","system_services","docker","podman","goreecloud_containers")}}
        self.assertEqual(validate(o,"home-server",t),o)
        with self.assertRaises(ValueError):validate(o,"vps-ecosystem",t)
        with self.assertRaises(ValueError):validate(o,"home-server",t+dt.timedelta(seconds=7201))
        self.assertNotEqual(challenge(o),challenge(dict(o,slot="vps-ecosystem")))
    def test_values(self):
        for x in (-1,True,2**63):
            with self.assertRaises(ValueError):number(x)
        with self.assertRaises(ValueError):version("bad\nsecret")
if __name__=="__main__":unittest.main()
