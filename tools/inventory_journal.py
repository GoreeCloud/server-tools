"""Bounded fleet observation history and canonical-publication preview (no remote writes)."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from inventory_toolchain import read_aggregate
from inventory_exchange import private_dir
from inventory_admission import evaluate, policy_matches, add_policy_arguments, expected_policy

CAP = 96
LIMIT = 1024 * 1024
SLOTS = ("home-server", "vps-ecosystem")
TOOLS = ("server-tools", "ucli-tools", "headless", "passwordless")

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def load(path):
    path=Path(path)
    private_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        s=os.fstat(stream.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:
            raise ValueError("unsafe input")
        raw=stream.read(LIMIT+1)
    if len(raw)>LIMIT:
        raise ValueError("oversize input")
    return json.loads(raw),raw

def timestamp(value):
    t=dt.datetime.fromisoformat(value)
    if t.tzinfo is None:
        raise ValueError("timezone required")
    return t

def projection(path,now,signature_status=None,expected=None):
    obj,raw=load(path)
    rows,checked_digest,age=read_aggregate(path,now)
    if checked_digest!=digest(raw):
        raise ValueError("input changed")
    t=obj["toolchain"]
    if (t.get("schema_version")!=1 or t.get("scope")!="home-server-local-readiness-and-fleet-observations"
        or t.get("production_authentication_verified") is not False
        or t.get("production_browser_workflows_verified") is not False
        or t.get("remote_execution_authorized") is not False
        or obj.get("identity_attested") is not False):
        raise ValueError("unexpected toolchain scope")
    probes=t["probes"]
    if [p["tool"] for p in probes]!=list(TOOLS) or any(p["state"] not in ("verified_local_preview","unavailable_or_invalid") for p in probes):
        raise ValueError("invalid probes")
    admission=evaluate(signature_status,rows,t.get("aggregate_sha256"),now,expected) if signature_status is not None else {"admitted":False,"state":"not_checked"}
    embedded=t.get("signature_admission",{})
    admitted=bool(admission["admitted"] and embedded.get("admitted") is True and embedded.get("status_sha256")==admission.get("status_sha256") and policy_matches(embedded,expected) and age<=1800)
    hosts=[]
    for row in rows:
        h={"slot":row["slot"],"state":row["state"]}
        if "observation" in row:
            o=row["observation"]
            used,free=o["root_used_bytes"],o["root_available_bytes"]
            if used+free==0 or o["root_use_percent"]!=(100*used+used+free-1)//(used+free):
                raise ValueError("invalid capacity arithmetic")
            h.update({k:o[k] for k in ("observed_at","platform","logical_cpus","memory_total_bytes","root_total_bytes","root_use_percent","capacity_crosscheck")})
        hosts.append(h)
    result={"observed_at":obj["evaluated_at"],"source_sha256":digest(raw),"report_fresh":age<=1800,
            "hosts":hosts,"tools":{p["tool"]:p["state"] for p in probes},"signature_admitted":admitted}
    if expected is not None:result["trust_policy"]=expected
    return result

def changes(old,new):
    if old is None: return ["initial_observation"]
    result=[]
    for a,b in zip(old["hosts"],new["hosts"]):
        for field in ("state","platform","logical_cpus","memory_total_bytes","root_total_bytes","capacity_crosscheck"):
            if a.get(field)!=b.get(field): result.append(b["slot"]+":"+field)
        def tier(h):
            x=h.get("root_use_percent")
            return "unknown" if x is None else "emergency" if x>=95 else "critical" if x>=90 else "warning" if x>=80 else "normal"
        if tier(a)!=tier(b): result.append(b["slot"]+":root_usage_tier")
    for name in TOOLS:
        if old["tools"][name]!=new["tools"][name]: result.append(name+":readiness")
    if old.get("signature_admitted",False)!=new["signature_admitted"]: result.append("report:signature_admission")
    if old.get("trust_policy")!=new.get("trust_policy"):result.append("report:trust_policy")
    if old["report_fresh"]!=new["report_fresh"]: result.append("report:freshness")
    return result

def write(path,obj):
    payload=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()
    if len(payload)>LIMIT: raise ValueError("oversize output")
    path=Path(path); parent=private_dir(path.parent)
    if path.is_symlink(): raise ValueError("unsafe output")
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=parent,prefix=".inventory-journal-",delete=False) as f:
            tmp=Path(f.name);os.fchmod(f.fileno(),0o600)
            f.write(payload);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        if path.read_bytes()!=payload: raise ValueError("readback mismatch")
    finally:
        if tmp is not None and tmp.exists():tmp.unlink()

def update(report,history,now,signature_status=None,expected=None):
    history=Path(history);private_dir(history.parent)
    if Path(report).resolve()==history.resolve(): raise ValueError("separate output required")
    lock=os.open(history.parent/".inventory-journal.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(lock)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1: raise ValueError("unsafe lock")
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        latest=projection(report,now,signature_status,expected)
        if history.exists() or history.is_symlink():
            prior,_=load(history)
            if prior.get("kind")!="private-inventory-journal" or prior.get("schema_version")!=1: raise ValueError("unexpected history")
            entries=prior["entries"]
            if not isinstance(entries,list) or not 1<=len(entries)<=CAP:raise ValueError("invalid history length")
            previous=entries[-1]["observation"]
            if timestamp(latest["observed_at"])<timestamp(previous["observed_at"]):raise ValueError("rollback refused")
            if latest["observed_at"]==previous["observed_at"] and latest["source_sha256"]!=previous["source_sha256"]:raise ValueError("same-time mutation refused")
        else: entries=[];previous=None
        # Repeated reads are idempotent; stale transitions still become explicit evidence.
        delta=changes(previous,latest)
        if previous!=latest:
            entries=(entries+[{"observation":latest,"changes":delta}])[-CAP:]
        result={"schema_version":1,"kind":"private-inventory-journal","capacity":CAP,
                "evaluated_at":now.isoformat(),"entries":entries,
                "publication_preview":{"canonical_write_performed":False,"identity_attested":False,
                    "report_fresh":latest["report_fresh"],"signature_admitted":latest["signature_admitted"],
                    "hosts":latest["hosts"] if latest["signature_admitted"] else [{"slot":h["slot"],"state":"not_admitted"} for h in latest["hosts"]],"tools":latest["tools"],
                    "source_sha256":latest["source_sha256"],"changes":delta}}
        if expected is not None:result["publication_preview"]["trust_policy"]=expected
        write(history,result)
        return result
    finally:os.close(lock)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",required=True,type=Path);p.add_argument("--history",required=True,type=Path)
    p.add_argument("--signature-status",required=True,type=Path)
    add_policy_arguments(p)
    a=p.parse_args()
    try:
        result=update(a.report,a.history,dt.datetime.now(dt.timezone.utc),a.signature_status,expected_policy(a))
        print("inventory journal and publication preview readback verified")
        q=result["publication_preview"]
        return 0 if q["signature_admitted"] and q["report_fresh"] and all(h["state"]=="fresh" and h.get("capacity_crosscheck")=="matched" for h in q["hosts"]) and all(v=="verified_local_preview" for v in q["tools"].values()) else 3
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError):
        p.exit(1,"inventory journal refused; inspect private state\n")
if __name__=="__main__":raise SystemExit(main())
