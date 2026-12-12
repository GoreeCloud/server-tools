"""Offline fixtures; no host data or executable calls."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from server_inventory import refresh, collect

def fixture(exe, *args):
    return {("host","snapshot"): {"schema":1,"identity_included":False,"memory_total_kib":8,"memory_available_kib":4},
            ("storage","native"): {"schema":1,"total_bytes":100,"used_bytes":40,"available_bytes":50,"free_not_available_bytes":10},
            ("system","info"): {"os":"Linux","release":"6.12","architecture":"x86_64","logical_cpus":2},
            ("system","memory"): {"MemTotal_bytes":8192,"MemAvailable_bytes":4096,"SwapTotal_bytes":0,"SwapFree_bytes":0},
            ("system","disk","/"): {"total_bytes":100}}[args]

class Inventory(unittest.TestCase):
    def test_refresh_and_failure_preserves(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "current.json"
            result = refresh(directory,"/server","/ucli","test-slot",fixture)
            self.assertEqual(result["root_use_percent"],45)
            self.assertEqual(json.loads(target.read_bytes()),result)
            self.assertEqual(target.stat().st_mode & 0o777,0o600)
            before = target.read_bytes()
            def invalid(exe,*args):
                result = fixture(exe,*args)
                if args == ("system","disk","/"):
                    result["total_bytes"] = 101
                return result
            with self.assertRaises(ValueError):
                refresh(directory,"/server","/ucli","test-slot",invalid)
            self.assertEqual(target.read_bytes(),before)
            with self.assertRaises(ValueError):
                refresh(directory,"/server","/ucli","other-slot",fixture)
            self.assertEqual(target.read_bytes(),before)
    def test_invalid_slot(self):
        with self.assertRaises(ValueError):
            collect("/server","/ucli","../bad",fixture)
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "current.json"
            target.symlink_to("/dev/null")
            with self.assertRaises(ValueError):
                refresh(directory,"/server","/ucli","test-slot",fixture)
            self.assertTrue(target.is_symlink())
if __name__ == "__main__":
    unittest.main()
