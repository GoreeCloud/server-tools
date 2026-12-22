import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from inventory_key_policy import validate,digest,transition,admitted_pin
H="1"*64
V="2"*64
N="3"*64
def policy(g,rows):
    return {"schema":1,"kind":"inventory-key-policy-preview","generation":g,"keys":sorted([{"slot":s,"pin":p,"state":t} for s,p,t in rows],key=lambda r:(r["slot"],r["pin"]))}
def baseline():return policy(1,[("home-server",H,"active"),("vps-ecosystem",V,"active")])
def staged():return policy(2,[("home-server",H,"active"),("home-server",N,"staged"),("vps-ecosystem",V,"active")])
def rotated():return policy(3,[("home-server",H,"revoked"),("home-server",N,"active"),("vps-ecosystem",V,"active")])
class Policy(unittest.TestCase):
    def test_stage_rotate_revoke(self):
        a,b,c=baseline(),staged(),rotated()
        self.assertEqual(transition(a,b,digest(a))["next_generation"],2)
        self.assertEqual(admitted_pin(b,digest(b),"home-server"),H)
        self.assertEqual(transition(b,c,digest(b))["next_generation"],3)
        self.assertEqual(admitted_pin(c,digest(c),"home-server"),N)
        self.assertEqual(admitted_pin(c,digest(c),"vps-ecosystem"),V)
    def test_conflict_and_direct_activation(self):
        a,b,c=baseline(),staged(),rotated()
        with self.assertRaises(ValueError):transition(a,b,"0"*64)
        with self.assertRaises(ValueError):admitted_pin(c,digest(b),"home-server")
        with self.assertRaises(ValueError):transition(a,dict(c,generation=2),digest(a))
        with self.assertRaises(ValueError):transition(c,b,digest(c))
    def test_no_resurrection_or_deletion(self):
        c=rotated()
        with self.assertRaises(ValueError):transition(c,policy(4,[("home-server",H,"active"),("home-server",N,"revoked"),("vps-ecosystem",V,"active")]),digest(c))
        with self.assertRaises(ValueError):transition(c,policy(4,[("home-server",N,"active"),("vps-ecosystem",V,"active")]),digest(c))
        with self.assertRaises(ValueError):validate(policy(1,[("home-server",H,"active"),("vps-ecosystem",H,"active")]))
    def test_staged_cancel(self):
        b=staged();c=policy(3,[("home-server",H,"active"),("home-server",N,"revoked"),("vps-ecosystem",V,"active")])
        self.assertEqual(transition(b,c,digest(b))["next_generation"],3)
        self.assertEqual(admitted_pin(c,digest(c),"home-server"),H)
if __name__=="__main__":unittest.main()
