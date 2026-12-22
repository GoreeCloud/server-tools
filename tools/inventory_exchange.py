"""Owner-private shared storage inventory exchange; no identity attestation."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import fcntl

NAME = "inventory-preview-current.json"
SLOTS = ("home-server", "vps-ecosystem")
FSTYPES = ("fuseblk", "fuse.sshfs", "ext4")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9A-F]{16}")
COUNTERS = ("logical_cpus", "memory_total_bytes", "memory_available_bytes",
            "swap_total_bytes", "swap_free_bytes", "root_total_bytes",
            "root_used_bytes", "root_available_bytes", "root_use_percent")
def now():
    return dt.datetime.now(dt.timezone.utc)
def private_dir(path):
    p = Path(path)
    if not p.is_absolute() or p.resolve() != p:
        raise ValueError("noncanonical directory")
    s = p.stat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise ValueError("not an owner-private directory")
    return p

def validate(obj, slot):
    if (type(obj) is not dict or obj.get("schema_version") != 1 or obj.get("slot") != slot
            or obj.get("scope") != "local_root_and_memory" or obj.get("identity_attested") is not False
            or obj.get("capacity_crosscheck") not in ("matched", "not_available")):
        raise ValueError("invalid observation")
    timestamp = dt.datetime.fromisoformat(obj["observed_at"])
    if timestamp.tzinfo is None or (timestamp-now()).total_seconds() > 60:
        raise ValueError("invalid observation time")
    p = obj["platform"]
    platform = {k:p[k] for k in ("os","release","architecture")}
    if any(not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_.+~-]{1,128}",v) for v in platform.values()):
        raise ValueError("invalid platform")
    values = {k:obj[k] for k in COUNTERS}
    if any(type(v) is not int or not 0 <= v <= 2**63-1 for v in values.values()):
        raise ValueError("invalid counters")
    if (not values["logical_cpus"] or not values["memory_total_bytes"] or not values["root_total_bytes"]
        or values["memory_available_bytes"] > values["memory_total_bytes"]
        or values["swap_free_bytes"] > values["swap_total_bytes"]
        or values["root_used_bytes"] + values["root_available_bytes"] > values["root_total_bytes"]
        or values["root_use_percent"] > 100):
        raise ValueError("inconsistent counters")
    return {"schema_version":1,"slot":slot,"observed_at":timestamp.isoformat(),
            "platform":platform,**values,"scope":"local_root_and_memory",
            "capacity_crosscheck":obj["capacity_crosscheck"],"identity_attested":False}

def read(path, slot, shared=False):
    p=Path(path)
    private_dir(p.parent)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        modes=(0o600,0o700) if shared else (0o600,)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode) not in modes or s.st_nlink!=1:
            raise ValueError("unsafe observation file")
        data=f.read(65537)
    if len(data)>65536:
        raise ValueError("oversize observation")
    return validate(json.loads(data),slot)

class MountMismatch(ValueError):
    """Observed filesystem is not the explicitly expected mount."""

def expected_mount(fstype, uuid=None):
    """Refuse an incomplete expectation before any host is evaluated."""
    if fstype not in FSTYPES:
        raise ValueError("unsupported filesystem type")
    if uuid is not None and (fstype=="fuse.sshfs" or not UUID.fullmatch(uuid)):
        raise ValueError("invalid filesystem UUID")
    if fstype=="ext4" and uuid is None:
        raise ValueError("ext4 requires an enrolled filesystem UUID")

def mounted(mount, directory, fstype, uuid=None):
    """Return the private directory only when it sits on the expected mount.

    ext4 is also the usual root and general-purpose disk type, so its type and
    mount point alone do not identify a drive: an enrolled UUID is mandatory.
    """
    expected_mount(fstype,uuid)
    p=private_dir(directory)
    mount=Path(mount)
    if not mount.is_absolute() or mount.resolve()!=mount or not p.is_relative_to(mount):
        raise ValueError("unexpected mount boundary")
    r=subprocess.run(["/usr/bin/findmnt","-J","-T",str(p),"-o","TARGET,FSTYPE,UUID"],
                     check=True,capture_output=True,text=True,timeout=5)
    rows=json.loads(r.stdout)["filesystems"]
    if len(rows)!=1 or rows[0]["target"]!=str(mount) or rows[0]["fstype"]!=fstype:
        raise MountMismatch("mount identity mismatch")
    if uuid is not None and rows[0].get("uuid")!=uuid:
        raise MountMismatch("filesystem UUID mismatch")
    return p

def add_mount_arguments(parser, default=None):
    parser.add_argument("--fstype",required=default is None,default=default,choices=FSTYPES)
    parser.add_argument("--mount-uuid",help="enrolled filesystem UUID; mandatory for ext4")

def refusal(error):
    """Fixed, non-sensitive reason; never includes paths or identifiers."""
    return "mount_identity_mismatch" if isinstance(error,MountMismatch) else "refused"

def replace(path, value, slot=None, shared=False):
    path=Path(path)
    p=private_dir(path.parent)
    # Cooperative single writer per dedicated slot; lock in local state via scheduler.
    if path.is_symlink():
        raise ValueError("symlink refused")
    if path.exists():
        if slot is not None:
            old=read(path,slot,shared)
            if dt.datetime.fromisoformat(old["observed_at"]) > dt.datetime.fromisoformat(value["observed_at"]):
                raise ValueError("observation rollback refused")
        else:
            s=path.stat()
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:
                raise ValueError("unsafe aggregate target")
            if s.st_size>65536 or json.loads(path.read_bytes()).get("kind")!="private-fleet-inventory":
                raise ValueError("unexpected aggregate target")
    payload=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    temp=None
    try:
        with tempfile.NamedTemporaryFile(dir=p,prefix=".inventory-preview-",delete=False) as f:
            temp=Path(f.name)
            if not shared:
                os.fchmod(f.fileno(),0o600)
            f.write(payload); f.flush(); os.fsync(f.fileno())
        os.replace(temp,path)
        fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        if path.read_bytes()!=payload:
            raise ValueError("publication readback mismatch")
    finally:
        if temp is not None and temp.exists():
            temp.unlink()

def publish(source,mount,receipts,fstype,slot,uuid=None):
    obj=read(source,slot)
    if (now()-dt.datetime.fromisoformat(obj["observed_at"])).total_seconds()>1800:
        raise ValueError("stale local observation")
    path=mounted(mount,receipts,fstype,uuid)/NAME
    replace(path,obj,slot,shared=True)
    return obj

def aggregate(mount,home,vps,fstype,uuid=None):
    expected_mount(fstype,uuid)
    rows=[]
    for slot,p in zip(SLOTS,(home,vps)):
        row={"slot":slot,"state":"unavailable","online_attested":False}
        try:
            d=mounted(mount,p,fstype,uuid)
            obj=read(d/NAME,slot,True)
            age=max(0,int((now()-dt.datetime.fromisoformat(obj["observed_at"])).total_seconds()))
            row.update(state="stale" if age>1800 else "fresh",age_seconds=age,observation=obj)
        except FileNotFoundError:
            row["state"]="missing"
        except MountMismatch:
            # Existing readers accept a fixed state set, so keep it and add detail.
            row.update(state="invalid",reason="mount_identity_mismatch")
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
            row["state"]="invalid"
        rows.append(row)
    return {"schema_version":1,"kind":"private-fleet-inventory","evaluated_at":now().isoformat(),
            "max_age_seconds":1800,"identity_attested":False,"hosts":rows}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("publish","aggregate"))
    p.add_argument("--mount",required=True,type=Path)
    add_mount_arguments(p)
    p.add_argument("--slot",choices=SLOTS)
    p.add_argument("--source",type=Path); p.add_argument("--receipts",type=Path)
    p.add_argument("--home",type=Path); p.add_argument("--vps",type=Path)
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    try:
        if a.mode=="publish":
            if not all((a.slot,a.source,a.receipts)):
                p.error("publication arguments required")
            private_dir(a.source.parent)
            fd=os.open(a.source.parent/".inventory-exchange.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
            try:
                info=os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:
                    raise ValueError("unsafe exchange lock")
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                publish(a.source,a.mount,a.receipts,a.fstype,a.slot,a.mount_uuid)
            finally:
                os.close(fd)
            print("inventory publication readback verified")
        else:
            if not all((a.home,a.vps,a.output)):
                p.error("aggregation arguments required")
            obj=aggregate(a.mount,a.home,a.vps,a.fstype,a.mount_uuid)
            replace(a.output,obj)
            print("fleet aggregate readback verified")
            if any(r["state"]!="fresh" or r["observation"]["capacity_crosscheck"]!="matched" for r in obj["hosts"]):
                return 3
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:
        p.exit(1,f"inventory exchange failed ({refusal(error)}); inspect private state before retry\n")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
