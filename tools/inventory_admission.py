"""Exact-aggregate signature admission; owner-local evidence, not access authority."""
import datetime as dt
import hashlib
import json
import re
import os
from pathlib import Path
import stat
from inventory_exchange import private_dir

SLOTS=("home-server","vps-ecosystem")
DOMAIN=b"goreecloud-inventory-receipt-v1\0"
MAX_AGE=1800

def challenge(obj):
    raw=json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return hashlib.sha256(DOMAIN+raw).hexdigest()

def read_status(path):
    p=Path(path);private_dir(p.parent)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:
            raise ValueError("unsafe signature status")
        raw=f.read(65537)
    if len(raw)>65536:raise ValueError("oversize signature status")
    return json.loads(raw),hashlib.sha256(raw).hexdigest()

def age(value,at):
    t=dt.datetime.fromisoformat(value)
    if t.tzinfo is None:raise ValueError("timezone required")
    return (at-t).total_seconds()

def expectation(generation=None,sha=None):
    if generation is None and sha is None:return None
    if type(generation) is not int or not 1<=generation<=2**31-1 or not isinstance(sha,str) or not re.fullmatch(r"[0-9a-f]{64}",sha):raise ValueError("complete policy expectation required")
    return {"generation":generation,"sha256":sha,"identity_attested":False}

def add_policy_arguments(parser):
    parser.add_argument("--expected-policy-generation",type=int)
    parser.add_argument("--expected-policy-sha")

def expected_policy(args):
    return expectation(getattr(args,"expected_policy_generation",None),getattr(args,"expected_policy_sha",None))

def policy_matches(record,expected):
    if expected is None:return "trust_policy" not in record
    value=record.get("trust_policy")
    return (type(value) is dict and type(value.get("generation")) is int
            and value==expected and value.get("identity_attested") is False)

def evaluate(path,rows,aggregate_sha,at,expected=None):
    result={"state":"unavailable_or_invalid","admitted":False,"identity_attested":False}
    try:
        status,digest=read_status(path)
        if (status.get("schema_version")!=1 or status.get("kind")!="private-inventory-signature-status"
                or status.get("identity_attested") is not False or status.get("access_authorized") is not False):
            return result
        result["status_sha256"]=digest
        if not policy_matches(status,expected):
            result["state"]="policy_mismatch";return result
        if expected is not None:result["trust_policy"]=expected
        if not 0<=age(status["evaluated_at"],at)<=MAX_AGE:
            result["state"]="stale_or_future";return result
        if status["aggregate_sha256"]!=aggregate_sha:
            result["state"]="aggregate_mismatch";return result
        if ([r["slot"] for r in rows]!=list(SLOTS) or status["hosts"]!=[{"slot":s,"state":"signature_matched"} for s in SLOTS]
                or status["all_signatures_matched"] is not True or set(status["watermarks"])!=set(SLOTS)):
            result["state"]="incomplete";return result
        for row in rows:
            obs=row["observation"];mark=status["watermarks"][row["slot"]]
            if (row["state"]!="fresh" or not 0<=age(obs["observed_at"],at)<=MAX_AGE
                    or mark!={"observed_at":obs["observed_at"],"digest":challenge(obs)}):
                result["state"]="observation_mismatch";return result
        result.update(state="signature_matched",admitted=True,verified_at=status["evaluated_at"])
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        pass
    return result
