import hashlib
import json
from pathlib import Path
from types import SimpleNamespace as NS
import tempfile
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_policy_binding import resolve
from inventory_key_policy import digest

class Binding(unittest.TestCase):
    def test_legacy_and_partial(self):
        legacy={"home-server":("k","p")}
        self.assertEqual(resolve(NS(),legacy),(legacy,None))
        with self.assertRaises(ValueError):resolve(NS(),{"home-server":(None,None)})
        with self.assertRaises(ValueError):resolve(NS(trust_policy="x"),legacy)
    def test_policy_and_key_alias(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);policyfile=root/"policy.json"
            def key(body):
                raw=body.encode();pin=hashlib.sha256(raw).hexdigest()
                p=root/(pin+".pub");p.write_bytes(raw);p.chmod(0o600);return pin
            h=key("ssh-ed25519 "+"A"*60+" inventory-preview-only\n")
            v=key("ssh-ed25519 "+"B"*60+" inventory-preview-only\n")
            def policy(pins):
                return {"schema":1,"kind":"inventory-key-policy-preview","generation":1,"keys":[{"slot":s,"pin":p,"state":"active"} for s,p in zip(("home-server","vps-ecosystem"),pins)]}
            def args(p):
                policyfile.write_text(json.dumps(p));policyfile.chmod(0o600)
                return NS(trust_policy=policyfile,trust_policy_sha=digest(p),trust_policy_keys=root)
            legacy={"home-server":(None,None),"vps-ecosystem":(None,None)}
            a=args(policy((h,v)))
            keys,evidence=resolve(a,legacy)
            self.assertEqual(keys["home-server"][1],h);self.assertEqual(evidence["generation"],1)
            with self.assertRaises(ValueError):resolve(a,{"home-server":("k","p")})
            a.trust_policy_sha="0"*64
            with self.assertRaises(ValueError):resolve(a,legacy)
            alias=key("ssh-ed25519  "+"A"*60+" inventory-preview-only\n")
            with self.assertRaises(ValueError):resolve(args(policy((h,alias))),legacy)
            a=args(policy((h,v)));policyfile.write_text('{"schema":1,"schema":1}')
            with self.assertRaises(ValueError):resolve(a,legacy)
if __name__=="__main__":unittest.main()
