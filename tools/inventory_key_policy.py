"""Owner-local inventory key policy preview; no live enrollment or access authority."""
import hashlib
import json
import re
from inventory_signatures import public_key, verify_tuple

SLOTS=("home-server","vps-ecosystem")
STATES=("staged","active","revoked")
MAX_KEYS=16

def canonical(policy):
    return json.dumps(policy,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def digest(policy):
    return hashlib.sha256(canonical(policy)).hexdigest()

def validate(policy):
    if type(policy) is not dict or set(policy)!={"schema","kind","generation","keys"} or type(policy["schema"]) is not int or policy["schema"]!=1 or policy["kind"]!="inventory-key-policy-preview":
        raise ValueError("policy scope")
    g=policy["generation"]
    if type(g) is not int or not 1<=g<=2**31-1:raise ValueError("generation")
    rows=policy["keys"]
    if type(rows) is not list or not 2<=len(rows)<=MAX_KEYS:raise ValueError("key count")
    seen=set()
    for row in rows:
        if type(row) is not dict or set(row)!={"slot","pin","state"} or row["slot"] not in SLOTS or row["state"] not in STATES or not isinstance(row["pin"],str) or not re.fullmatch(r"[0-9a-f]{64}",row["pin"]):
            raise ValueError("key row")
        if row["pin"] in seen:raise ValueError("duplicate or cross-slot key")
        seen.add(row["pin"])
    if rows!=sorted(rows,key=lambda r:(r["slot"],r["pin"])):raise ValueError("noncanonical order")
    for slot in SLOTS:
        slot_rows=[r for r in rows if r["slot"]==slot]
        if sum(r["state"]=="active" for r in slot_rows)!=1 or sum(r["state"]=="staged" for r in slot_rows)>1:
            raise ValueError("slot key cardinality")
    return policy

def admitted_pin(policy,expected_digest,slot):
    validate(policy)
    if digest(policy)!=expected_digest or slot not in SLOTS:raise ValueError("untrusted policy or slot")
    return next(r["pin"] for r in policy["keys"] if r["slot"]==slot and r["state"]=="active")

def transition(old,new,expected_old):
    validate(old);validate(new)
    if digest(old)!=expected_old or new["generation"]!=old["generation"]+1:raise ValueError("conflict or rollback")
    prior={r["pin"]:r for r in old["keys"]}
    following={r["pin"]:r for r in new["keys"]}
    if not set(prior)<=set(following):raise ValueError("key history removal")
    changed=False
    allowed={"active":{"active","revoked"},"staged":{"staged","active","revoked"},"revoked":{"revoked"}}
    for pin,r in following.items():
        if pin not in prior:
            if r["state"]!="staged":raise ValueError("new key must be staged")
            changed=True;continue
        previous=prior[pin]
        if r["slot"]!=previous["slot"] or r["state"] not in allowed[previous["state"]]:
            raise ValueError("illegal key transition")
        changed|=r!=previous
    if not changed:raise ValueError("empty transition")
    return {"schema":1,"kind":"inventory-key-transition-preview","previous_generation":old["generation"],"next_generation":new["generation"],"previous_sha256":digest(old),"next_sha256":digest(new),"live_policy_modified":False,"access_authorized":False}

def verify_observation(binary,policy,expected_digest,slot,keyfile,obj,sig):
    if obj.get("slot")!=slot:raise ValueError("observation slot")
    pin=admitted_pin(policy,expected_digest,slot)
    # Verify key bytes against the active policy pin before using the existing proof verifier.
    key=public_key(keyfile,pin)
    verify_tuple(binary,key,obj,sig)
    return {"schema":1,"kind":"inventory-key-policy-proof-preview","slot":slot,"generation":policy["generation"],"policy_sha256":expected_digest,"signature_matches_active_key":True,"freshness_verified":False,"identity_attested":False,"access_authorized":False}
