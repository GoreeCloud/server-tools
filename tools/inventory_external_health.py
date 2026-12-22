"""Cross-host inventory heartbeat and bounded authenticated notification relay."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import runpy
import stat
import subprocess
import tempfile
import fcntl
from inventory_exchange import private_dir, mounted, add_mount_arguments, refusal
from inventory_journal import load, write
from inventory_admission import age

NAME="inventory-health-status-v1.json"
NAMESPACE="goreecloud-inventory-health-v1"
MAX_AGE=1200
RECEIPT_SIZE=1024
DOMAIN=b"goreecloud-inventory-health-v1\0"
ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
STATES=("healthy","fault")

def canonical(o):
    return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def message(o):
    return hashlib.sha256(DOMAIN+canonical(o)).hexdigest().encode("ascii")

def read_private(p,shared=False):
    p=Path(p);private_dir(p.parent)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode) not in ((0o600,0o700) if shared else (0o600,)) or s.st_nlink!=1:raise ValueError("unsafe file")
        raw=f.read(8193)
    if len(raw)>8192:raise ValueError("oversize input")
    return raw

def unique_pairs(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("duplicate JSON key")
        result[k]=v
    return result

def parse(raw,at):
    if len(raw)>8192:raise ValueError("oversize")
    e=json.loads(raw,object_pairs_hook=unique_pairs)
    if type(e) is not dict or set(e)!={"payload","signature"}:raise ValueError("envelope")
    o=e["payload"];sig=e["signature"]
    if type(o) is not dict or set(o)!={"schema","slot","evaluated_at","state"} or type(o["schema"]) is not int or o["schema"]!=1 or o["slot"]!="home-server" or o["state"] not in STATES:raise ValueError("scope")
    if not 0<=age(o["evaluated_at"],at)<=MAX_AGE:raise ValueError("stale")
    if not isinstance(sig,str) or len(sig)>4096 or not sig.startswith("-----BEGIN SSH SIGNATURE-----\n") or not sig.endswith("-----END SSH SIGNATURE-----\n"):raise ValueError("signature")
    return o,sig

def receipt(o,sig):
    """Constant-size file: gateways can cache a size, and the state word varies."""
    raw=canonical({"payload":o,"signature":sig})
    if len(raw)>=RECEIPT_SIZE:raise ValueError("oversize receipt")
    return raw.ljust(RECEIPT_SIZE-1)+b"\n"

def publish(a,at):
    health,_=load(a.health)
    if health.get("schema_version")!=1 or health.get("kind")!="private-inventory-health" or health.get("identity_attested") is not False or not 0<=age(health["evaluated_at"],at)<=120:raise ValueError("fresh health evaluation required")
    if not isinstance(health["issues"],list) or not isinstance(health["transition"]["active_issues"],list):raise ValueError("health schema")
    o={"schema":1,"slot":"home-server","evaluated_at":health["evaluated_at"],"state":"fault" if health["issues"] or health["transition"]["active_issues"] else "healthy"}
    key=Path(a.key);private_dir(key.parent);s=key.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:raise ValueError("unsafe key")
    sig=subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(key),"-n",NAMESPACE],input=message(o),capture_output=True,timeout=8,check=True,env=ENV).stdout.decode("ascii")
    dest=mounted(a.mount,a.receipts,a.fstype,a.mount_uuid)/NAME
    if dest.exists() or dest.is_symlink():
        oldraw=read_private(dest,True);old=json.loads(oldraw)["payload"]
        oldt=dt.datetime.fromisoformat(old["evaluated_at"]);newt=dt.datetime.fromisoformat(o["evaluated_at"])
        if oldt>newt or (oldt==newt and old!=o):raise ValueError("rollback")
    raw=receipt(o,sig);parse(raw,at)
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=dest.parent,prefix=".inventory-health-",delete=False) as f:
            tmp=Path(f.name);f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,dest)
        fd=os.open(dest.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
        if read_private(dest,True)!=raw:raise ValueError("readback")
    finally:
        if tmp is not None and tmp.exists():tmp.unlink()

def fetch(config,state):
    # Existing scoped SFTP route only. Never accept bytes from failed transfer.
    with tempfile.TemporaryDirectory(dir=state,prefix=".health-fetch-") as d:
        p=Path(d)/"receipt"
        def limit():resource.setrlimit(resource.RLIMIT_FSIZE,(8192,8192))
        r=subprocess.run(["/usr/bin/sftp","-F",str(config),"-b","-","goreecloud-extended-storage"],input=("get /Receipts/"+NAME+" "+str(p)+"\n").encode(),capture_output=True,timeout=12,preexec_fn=limit)
        if r.returncode!=0:
            if b"close remote" not in r.stderr.lower() or b"failure" not in r.stderr.lower():
                raise ValueError("transport failed")
            # Discard all bytes from failed SFTP; qualify independent mounted read.
            return fetch_close_fallback(config)
        raw=p.read_bytes()
        if len(raw)>8192:raise ValueError("oversize")
        return raw

def fetch_close_fallback(config):
    mount=Path(config).parent/"mount"
    def check():
        p=subprocess.run(["/usr/bin/findmnt","-J","-M",str(mount),"-o","SOURCE,TARGET,FSTYPE,OPTIONS"],capture_output=True,check=True,timeout=3)
        rows=json.loads(p.stdout)["filesystems"]
        if len(rows)!=1:raise ValueError("mount identity")
        r=rows[0]
        if r["source"]!="goreecloud-extended-storage:/" or r["target"]!=str(mount) or r["fstype"]!="fuse.sshfs" or not {"rw","nodev","nosuid","noexec","default_permissions"}<=set(r["options"].split(",")):raise ValueError("mount identity")
    check()
    p=subprocess.run(["/usr/bin/sftp","-F",str(config),"-b","-","goreecloud-extended-storage"],input=("ls -l /Receipts/"+NAME+"\n").encode(),capture_output=True,check=True,timeout=5)
    code="import sys,os,stat; p=sys.argv[1]; fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK); s=os.fstat(fd); assert stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700 and s.st_nlink==1; b=os.read(fd,8193); os.close(fd); assert 0<len(b)<=8192; sys.stdout.buffer.write(b)"
    p=subprocess.run(["/usr/bin/python3","-I","-B","-c",code,str(mount/"Receipts"/NAME)],capture_output=True,check=True,timeout=5)
    check()
    return p.stdout

def verify(raw,keyfile,pin,state,at):
    o,sig=parse(raw,at)
    key=read_private(keyfile)
    if hashlib.sha256(key).hexdigest()!=pin:raise ValueError("pin mismatch")
    bits=key.decode("ascii").strip().split()
    if len(bits)!=3 or bits[0]!="ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/=]{40,100}",bits[1]) or bits[2]!="inventory-preview-only":raise ValueError("invalid key")
    with tempfile.TemporaryDirectory(dir=state,prefix=".health-verify-") as d:
        p=Path(d);allowed=p/"allowed";signature=p/"signature"
        allowed.write_text("inventory-health namespaces=\""+NAMESPACE+"\" "+" ".join(bits[:2])+"\n");signature.write_text(sig)
        subprocess.run(["/usr/bin/ssh-keygen","-Y","verify","-f",str(allowed),"-I","inventory-health","-n",NAMESPACE,"-s",str(signature)],input=message(o),capture_output=True,timeout=8,check=True,env=ENV)
    return o

def observed(old,o):
    if o is None:return "unverified"
    mark=old.get("watermark")
    if mark:
        t=dt.datetime.fromisoformat(o["evaluated_at"]);prev=dt.datetime.fromisoformat(mark["evaluated_at"])
        if t<prev or (t==prev and o!=mark):return "unverified"
    return o["state"]

def decide(old,state,sample):
    active=old.get("active","healthy")
    n=old.get("healthy_samples",0);last=old.get("last_healthy")
    if state!="healthy":return state,0,None
    if active=="healthy":return "healthy",0,None
    if sample is not None and sample!=last:n+=1;last=sample
    return ("healthy",0,None) if n>=2 else (active,n,last)

def deliver(adapter,pin,text):
    p=Path(adapter);s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o022 or hashlib.sha256(p.read_bytes()).hexdigest()!=pin:raise ValueError("adapter not reviewed")
    # Existing authenticated category adapter; no credentials read by this script.
    return runpy.run_path(str(p))["notify"](text,"services") is True

def notification_plan(old,active):
    """Persist unresolved prior delivery across transitions, including recovery."""
    previous=old.get("delivered","healthy")
    prior_active=old.get("active","healthy")
    attempts=old.get("attempts",0)
    status=old.get("notification","unchanged")
    if previous not in ("healthy","fault","unverified") or prior_active not in ("healthy","fault","unverified") or type(attempts) is not int or not 0<=attempts<=3:
        raise ValueError("invalid notification state")
    unresolved=old.get("previous_unresolved")
    if prior_active!=active and status in ("attempt_pending","delivery_failed","delivery_unresolved"):
        unresolved={"state":prior_active,"attempts":attempts,"status":status}
    # A recovery after an unacknowledged fault must still be reported.
    recovery_due=(active=="healthy" and (prior_active!="healthy" or old.get("recovery_due") is True) and
                  (previous!="healthy" or unresolved is not None))
    if prior_active!=active:attempts=0
    due=previous!=active or recovery_due
    return previous,attempts,unresolved,recovery_due,due

def monitor(a,at):
    from inventory_policy_binding import resolve
    bindings,policy=resolve(a,{"home-server":(a.key,a.key_pin)})
    key,pin=bindings["home-server"]
    state=private_dir(a.state);out=state/"external-health-current.json"
    old={}
    if out.exists() or out.is_symlink():
        old,_=load(out)
        if old.get("kind")!="private-inventory-external-health":raise ValueError("state schema")
    o=None
    try:o=verify(fetch(a.config,state),key,pin,state,dt.datetime.now(dt.timezone.utc))
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):pass
    at=dt.datetime.now(dt.timezone.utc)
    status=observed(old,o)
    active,n,last=decide(old,status,o["evaluated_at"] if o else None)
    previous,attempts,unresolved,recovery_due,due=notification_plan(old,active)
    record={"schema_version":1,"kind":"private-inventory-external-health","evaluated_at":at.isoformat(),
            "observed":status,"active":active,"healthy_samples":n,"last_healthy":last,
            "watermark":o if o and status!="unverified" else old.get("watermark"),
            "delivered":previous,"attempts":attempts,"notification":"unchanged","identity_attested":False,
            "previous_unresolved":unresolved,"recovery_due":recovery_due}
    if policy is not None:record["trust_policy"]=policy
    if due:
        if attempts>=3:record["notification"]="delivery_unresolved"
        else:
            record["attempts"]=attempts+1;record["notification"]="attempt_pending"
            write(out,record)
            texts={"healthy":"GoreeCloud inventory: verified pipeline recovery; earlier fault notification may not have been delivered." if recovery_due and previous=="healthy" else "GoreeCloud inventory: verified pipeline recovery.","fault":"GoreeCloud inventory: signed pipeline status reports a fault.","unverified":"GoreeCloud inventory: Home Server pipeline status is unavailable or unverified."}
            try:accepted=deliver(a.adapter,a.adapter_pin,texts[active])
            except Exception:accepted=False
            if accepted:record.update(delivered=active,attempts=0,notification="accepted_by_ntfy",recovery_due=False)
            else:record["notification"]="delivery_failed"
    write(out,record)
    print("external inventory status",status,"notification",record["notification"])
    return 0 if active=="healthy" and record["notification"] not in ("delivery_failed","delivery_unresolved") else 3

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="mode",required=True)
    pub=sub.add_parser("publish");mon=sub.add_parser("monitor")
    for x in ("health","key","mount","receipts"):pub.add_argument("--"+x,required=True,type=Path)
    add_mount_arguments(pub,"fuseblk")
    for x in ("state","config","adapter"):mon.add_argument("--"+x,required=True,type=Path)
    mon.add_argument("--key",type=Path)
    mon.add_argument("--adapter-pin",required=True)
    mon.add_argument("--key-pin")
    from inventory_policy_binding import add_arguments
    add_arguments(mon)
    a=p.parse_args();at=dt.datetime.now(dt.timezone.utc)
    try:
        if a.mode=="publish":
            publish(a,at);print("signed health heartbeat readback verified");return 0
        fd=os.open(private_dir(a.state)/".external-health.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:raise ValueError("unsafe lock")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return monitor(a,at)
        finally:os.close(fd)
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:p.exit(1,f"external inventory health refused ({refusal(error)})\n")
if __name__=="__main__":raise SystemExit(main())
