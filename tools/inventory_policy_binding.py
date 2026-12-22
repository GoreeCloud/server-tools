"""Shared, opt-in trust-policy binding for inventory verifier previews."""
import json
from pathlib import Path
from inventory_exchange import private_dir
from inventory_key_policy import validate,digest,admitted_pin
from inventory_signatures import bounded,public_key

def unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("duplicate policy field")
        result[k]=v
    return result

def add_arguments(parser):
    parser.add_argument("--trust-policy",type=Path)
    parser.add_argument("--trust-policy-sha")
    parser.add_argument("--trust-policy-keys",type=Path)

def resolve(a,legacy):
    settings=[getattr(a,k,None) for k in ("trust_policy","trust_policy_sha","trust_policy_keys")]
    if not any(x is not None for x in settings):
        if any(k is None or p is None for k,p in legacy.values()):raise ValueError("explicit legacy key and pin required")
        return legacy,None
    if any(x is None for x in settings) or any(k is not None or p is not None for k,p in legacy.values()):
        raise ValueError("choose complete policy or legacy pins, never both")
    path,expected,root=settings
    policy=validate(json.loads(bounded(path),object_pairs_hook=unique))
    if digest(policy)!=expected:raise ValueError("policy digest mismatch")
    root=private_dir(root)
    identities=set()
    for row in policy["keys"]:
        pin=row["pin"]
        key=public_key(root/(pin+".pub"),pin)
        if key in identities:raise ValueError("same key encoded under different pins")
        identities.add(key)
    result={}
    for slot in legacy:
        pin=admitted_pin(policy,expected,slot)
        result[slot]=(root/(pin+".pub"),pin)
    return result,{"generation":policy["generation"],"sha256":expected,"identity_attested":False}
