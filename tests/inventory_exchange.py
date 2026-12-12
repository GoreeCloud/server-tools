"""Local synthetic exchange; physical/SSHFS qualification separate."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_exchange import validate, read, replace, now
from server_inventory import collect_ucli
from server_inventory_test_fixture import fixture
def probe(exe,*args):
    return {"total_bytes":100,"used_bytes":40,"free_bytes":50} if args==("system","disk","/") else fixture(exe,*args)
class Exchange(unittest.TestCase):
    def test_private_projection_and_replace(self):
        d=collect_ucli("/ucli","vps-ecosystem",probe)
        d["unrelated_secret"]="synthetic-test"
        projected=validate(d,"vps-ecosystem")
        self.assertNotIn("unrelated_secret",projected)
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"current.json"
            replace(p,projected,"vps-ecosystem")
            self.assertEqual(read(p,"vps-ecosystem"),projected)
            replace(p,projected,"vps-ecosystem")
            self.assertEqual(read(p,"vps-ecosystem"),projected)
            with self.assertRaises(ValueError):
                read(p,"home-server")
    def test_refusal(self):
        d=collect_ucli("/ucli","vps-ecosystem",probe)
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"current.json"; p.symlink_to("/dev/null")
            with self.assertRaises(ValueError):
                replace(p,d,"vps-ecosystem")
        d["memory_available_bytes"]=999999
        with self.assertRaises(ValueError):
            validate(d,"vps-ecosystem")
if __name__=="__main__":
    unittest.main()
