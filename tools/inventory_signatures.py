"""Dedicated inventory signing, pinned Passwordless verification, no access authority."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import fcntl
from inventory_exchange import private_dir, read, validate, mounted, now, add_mount_arguments, expected_mount, refusal
from inventory_toolchain import pinned, read_aggregate
from inventory_journal import write, load

NAME="inventory-signed-preview.json"
DOMAIN=b"goreecloud-inventory-receipt-v1\0"
NAMESPACE="goreecloud-passwordless-proof-v1"
SLOTS=("home-server","vps-ecosystem")

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def challenge(obj):
    return hashlib.sha256(DOMAIN+canonical(obj)).hexdigest()

def bounded(path, shared=False):
    path=Path(path);private_dir(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode) not in ((0o600,0o700) if shared else (0o600,)) or s.st_nlink!=1:
            raise ValueError("unsafe receipt or public key")
        raw=f.read(65537)
    if len(raw)>65536:raise ValueError("oversize input")
    return raw

def public_key(path,digest):
    raw=bounded(path)
    if hashlib.sha256(raw).hexdigest()!=digest:raise ValueError("public key pin mismatch")
    key=raw.decode("ascii").strip().split()
    if len(key)!=3 or key[0]!="ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/=]{40,100}",key[1]) or key[2]!="inventory-preview-only":
        raise ValueError("unexpected public key")
    return " ".join(key[:2])

def envelope(obj,sig):
    return {"schema_version":1,"kind":"signed-inventory-preview","observation":obj,"signature":sig}

def parse(raw,slot):
    e=json.loads(raw)
    if set(e)!= {"schema_version","kind","observation","signature"} or e["schema_version"]!=1 or e["kind"]!="signed-inventory-preview":
        raise ValueError("invalid envelope")
    obj=validate(e["observation"],slot)
    if obj!=e["observation"]:raise ValueError("noncanonical observation")
    sig=e["signature"]
    if not isinstance(sig,str) or len(sig)>16384 or not sig.startswith("-----BEGIN SSH SIGNATURE-----\n") or not sig.endswith("-----END SSH SIGNATURE-----\n"):
        raise ValueError("invalid signature framing")
    return obj,sig

def sign(source,key,slot):
    obj=read(source,slot)
    if not 0<= (now()-dt.datetime.fromisoformat(obj["observed_at"])).total_seconds()<=1800:
        raise ValueError("stale or future observation")
    key=Path(key);private_dir(key.parent)
    s=key.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:
        raise ValueError("unsafe signing key")
    # Private key remains on signer; OpenSSH reads it directly, not Python.
    r=subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(key),"-n",NAMESPACE],
                     input=challenge(obj).encode("ascii"),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                     timeout=8,check=True,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    e=envelope(obj,r.stdout.decode("ascii"))
    parse(canonical(e),slot)
    return e

def publish(a):
    private_dir(a.source.parent)
    fd=os.open(a.source.parent/".inventory-signing.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:raise ValueError("unsafe lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        dest=mounted(a.mount,a.receipts,a.fstype,a.mount_uuid)/NAME
        e=sign(a.source,a.key,a.slot)
        if dest.exists() or dest.is_symlink():
            old,_=parse(bounded(dest,True),a.slot)
            oldtime=dt.datetime.fromisoformat(old["observed_at"]);newtime=dt.datetime.fromisoformat(e["observation"]["observed_at"])
            if oldtime>newtime or (oldtime==newtime and old!=e["observation"]):raise ValueError("rollback or same-time mutation")
        raw=canonical(e)+b"\n";temp=None
        try:
            with tempfile.NamedTemporaryFile(dir=dest.parent,prefix=".inventory-signed-",delete=False) as f:
                temp=Path(f.name);f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(temp,dest)
            d=os.open(dest.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(d)
            finally:os.close(d)
            if bounded(dest,True)!=raw:raise ValueError("readback mismatch")
        finally:
            if temp is not None and temp.exists():temp.unlink()
    finally:os.close(fd)

def verify_tuple(binary,key,obj,sig):
    data=(challenge(obj)+"\n"+key+"\n"+sig).encode("ascii")
    p=subprocess.run([binary,"--json","proof","verify"],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                     timeout=10,check=True,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    if len(p.stdout)>4096 or json.loads(p.stdout)!={"schema":1,"status":"signature_matches_supplied_tuple","freshness_verified":False,"trusted":False,"authorized":False}:
        raise ValueError("unexpected Passwordless receipt")

def classify(obj,expected,prior,at):
    stamp=dt.datetime.fromisoformat(obj["observed_at"]);age=(at-stamp).total_seconds()
    if age<0 or age>1800:return "stale_or_future"
    if prior:
        old=dt.datetime.fromisoformat(prior["observed_at"])
        if stamp<old or (stamp==old and challenge(obj)!=prior["digest"]):return "rollback_or_mutation"
    if expected!=obj:return "aggregate_mismatch"
    return "signature_matched"

def verify(a):
    expected_mount(a.fstype,a.mount_uuid)
    from inventory_policy_binding import resolve
    bindings,policy=resolve(a,{"home-server":(a.home_key,a.home_pin),"vps-ecosystem":(a.vps_key,a.vps_pin)})
    binary=pinned(a.passwordless,a.passwordless_sha)
    rows,aggregate_sha,_=read_aggregate(a.aggregate,now())
    old={}
    if a.output.exists() or a.output.is_symlink():
        prev,_=load(a.output)
        if prev.get("kind")!="private-inventory-signature-status" or prev.get("schema_version")!=1:raise ValueError("unexpected output")
        old=prev["watermarks"]
    marks=dict(old);results=[]
    for row,path in zip(rows,(a.home,a.vps)):
        slot=row["slot"];k,sha=bindings[slot];result={"slot":slot,"state":"unavailable_or_invalid"}
        try:
            obj,sig=parse(bounded(mounted(a.mount,path,a.fstype,a.mount_uuid)/NAME,True),slot)
            verify_tuple(binary,public_key(k,sha),obj,sig)
            state=classify(obj,row.get("observation"),old.get(slot),now())
            result["state"]=state
            if state=="signature_matched":
                marks[slot]={"observed_at":obj["observed_at"],"digest":challenge(obj)}
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):pass
        results.append(result)
    complete=all(r["state"]=="signature_matched" for r in results)
    report={"schema_version":1,"kind":"private-inventory-signature-status","evaluated_at":now().isoformat(),
            "aggregate_sha256":aggregate_sha,"hosts":results,"watermarks":marks,"all_signatures_matched":complete,
            "identity_attested":False,"access_authorized":False}
    if policy is not None:report["trust_policy"]=policy
    write(a.output,report)
    return 0 if complete else 3

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="mode",required=True)
    signp=sub.add_parser("publish")
    ver=sub.add_parser("verify")
    for x in (signp,ver):
        x.add_argument("--mount",required=True,type=Path)
        add_mount_arguments(x)
    for name in ("source","key","receipts"):signp.add_argument("--"+name,required=True,type=Path)
    signp.add_argument("--slot",required=True,choices=SLOTS)
    for name in ("aggregate","home","vps","output"):ver.add_argument("--"+name,required=True,type=Path)
    for name in ("home-key","vps-key"):ver.add_argument("--"+name,type=Path)
    for name in ("passwordless","passwordless-sha"):ver.add_argument("--"+name,required=True)
    for name in ("home-pin","vps-pin"):ver.add_argument("--"+name)
    from inventory_policy_binding import add_arguments
    add_arguments(ver)
    a=p.parse_args()
    try:
        if a.mode=="publish":publish(a);print("signed inventory receipt readback verified");return 0
        if a.output.resolve()==a.aggregate.resolve():raise ValueError("separate output required")
        lock=os.open(private_dir(a.output.parent)/".inventory-verifier.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(lock)
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:raise ValueError("unsafe lock")
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            code=verify(a)
        finally:os.close(lock)
        print("inventory signature status readback verified")
        return code
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
        p.exit(1,f"inventory signing or verification refused ({refusal(error)})\n")
if __name__=="__main__":raise SystemExit(main())
