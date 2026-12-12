import sys
import unittest
import tempfile
import datetime as dt
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_health import capacity_band,assess,transition
class Health(unittest.TestCase):
    def test_policy_boundaries(self):
        self.assertEqual([capacity_band(x) for x in (79,80,89,90,94,95,100,None,101)],["normal","warning","warning","critical","critical","emergency","emergency","unknown","unknown"])
    def test_missing_state(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertIn("report_unavailable_or_invalid",assess(Path(t),dt.datetime.now(dt.timezone.utc))["issues"])
    def test_distinct_recovery(self):
        f=transition({},{"issues":["signature_not_admitted"],"sample":"a"})
        self.assertEqual(f["event"],"fault_changed")
        r=transition({"transition":f},{"issues":[],"sample":"b"})
        self.assertEqual(r["event"],"recovery_pending")
        r=transition({"transition":r},{"issues":[],"sample":"b"})
        self.assertEqual(r["recovery_samples"],1)
        r=transition({"transition":r},{"issues":[],"sample":"c"})
        self.assertEqual(r["event"],"recovered")
if __name__=="__main__":unittest.main()
