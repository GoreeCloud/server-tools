import datetime as dt
import sys
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_external_health import notification_plan,monitor,parse,canonical
from inventory_journal import load
class Delivery(unittest.TestCase):
    def test_recovery_due_after_unacknowledged_fault(self):
        old={"active":"fault","delivered":"healthy","attempts":3,"notification":"delivery_unresolved"}
        prev,n,u,recover,due=notification_plan(old,"healthy")
        self.assertEqual((prev,n,recover,due),("healthy",0,True,True))
        self.assertEqual(u["state"],"fault")
    def test_full_monitor_sequence(self):
        with tempfile.TemporaryDirectory() as t:
            state=Path(t);a=SimpleNamespace(state=state,config=state/"config",key=state/"key",key_pin="x",adapter=state/"adapter",adapter_pin="y")
            start=dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=30)
            def sample(n,kind):
                return {"schema":1,"slot":"home-server","evaluated_at":(start+dt.timedelta(seconds=n)).isoformat(),"state":kind}
            out=state/"external-health-current.json"
            with patch("inventory_external_health.fetch",return_value=b"fixture"),patch("inventory_external_health.verify") as v,patch("inventory_external_health.deliver",return_value=False) as d:
                v.return_value=sample(0,"healthy");self.assertEqual(monitor(a,start),0);d.assert_not_called()
                v.return_value=sample(1,"fault")
                for _ in range(4):self.assertEqual(monitor(a,start),3)
                self.assertEqual(d.call_count,3);self.assertEqual(load(out)[0]["notification"],"delivery_unresolved")
                v.return_value=sample(2,"healthy");self.assertEqual(monitor(a,start),3)
                self.assertEqual(monitor(a,start),3);self.assertEqual(d.call_count,3)
                v.return_value=sample(3,"healthy");self.assertEqual(monitor(a,start),3)
                self.assertEqual(load(out)[0]["recovery_due"],True)
                d.return_value=True
                self.assertEqual(monitor(a,start),0)
                result=load(out)[0];self.assertEqual(result["notification"],"accepted_by_ntfy")
                self.assertEqual(result["previous_unresolved"]["state"],"fault");self.assertFalse(result["recovery_due"])
                self.assertEqual(monitor(a,start),0);self.assertEqual(d.call_count,5)
    def test_duplicate_json_refused(self):
        with self.assertRaises(ValueError):parse(b'{"payload":{},"payload":{},"signature":"x"}',dt.datetime.now(dt.timezone.utc))
if __name__=="__main__":unittest.main()
