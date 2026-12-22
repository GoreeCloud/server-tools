"""Read-only, privacy-minimized extended server inventory and signed exchange."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from inventory_exchange import mounted, private_dir, add_mount_arguments, expected_mount, refusal
from inventory_journal import write
from inventory_signatures import bounded, public_key
from inventory_toolchain import pinned
from inventory_admission import age

SLOTS=("home-server","vps-ecosystem")
NAME="inventory-extended-signed-preview.json"
DOMAIN=b"goreecloud-inventory-extended-v1\0"
NS="goreecloud-passwordless-proof-v1"
LIMIT=1024*1024
ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(Path.home())}
MANAGERS=("apt","pacman","pip","npm","dnf","yum","zypper","apk","flatpak","snap","cargo","brew")
STATES=("created","running","paused","restarting","removing","exited","dead")
def now():return dt.datetime.now(dt.timezone.utc)
def canon(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def challenge(o):return hashlib.sha256(DOMAIN+canon(o)).hexdigest()
def run(cmd):
    p=subprocess.run(cmd,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=12,check=True)
    if len(p.stdout)>LIMIT:raise ValueError("oversize probe")
    return p.stdout.decode("utf-8")
def number(n):
    if type(n) is not int or not 0<=n<=2**63-1:raise ValueError("counter")
    return n
def version(v):
    if not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_.+~:-]{1,100}",v):raise ValueError("version")
    return v
def counts(d,keys):return {k:number(d[k]) for k in keys}
def native(exe,args,scope,keys):
    d=json.loads(run([exe,*args]))
    if d.get("schema")!=1 or d.get("scope")!=scope:raise ValueError("native scope")
    return counts(d,keys)
def probe(fn):
    try:return {"state":"observed","data":fn()}
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):return {"state":"unavailable_or_invalid"}
def hardware():
    cpu=json.loads(run(["/usr/bin/lscpu","-J"]))["lscpu"]
    d={x["field"]:x["data"] for x in cpu}
    model=d["Model name:"]
    if not isinstance(model,str) or not re.fullmatch(r"[A-Za-z0-9 ()@.,_+/-]{1,160}",model):raise ValueError("model")
    disks=[]
    for x in json.loads(run(["/usr/bin/lsblk","--json","--bytes","--nodeps","--output","TYPE,SIZE,ROTA,TRAN"]))["blockdevices"]:
        if x["type"]!="disk":continue
        if x["tran"] not in (None,"usb","nvme","sata","sas","scsi","virtio","ata","mmc") or type(x["rota"]) is not bool:raise ValueError("disk")
        disks.append({"bytes":number(x["size"]),"rotational_reported":x["rota"],"transport":x["tran"]})
    if len(disks)>64:raise ValueError("disk bound")
    return {"architecture":version(d["Architecture:"]),"cpu_model":model,"logical_cpus":number(int(d["CPU(s):"])),"threads_per_core":number(int(d["Thread(s) per core:"])),"cores_per_socket":number(int(d["Core(s) per socket:"])),"sockets":number(int(d["Socket(s):"])),"disks":sorted(disks,key=lambda x:canon(x))}
def packages(server,ucli):
    d=native(server,["update","native"],"local_dpkg_status_database",("records","installed","residual_config","transitional","reinstall_required","held_selections"))
    raw=run(["/usr/bin/dpkg-query","-W","-f=${db:Status-Abbrev}\\t${binary:Package}\\t${Version}\\n"])
    installed=[]
    for line in raw.splitlines():
        status,name,v=line.split("\t")
        if len(status)!=3 or not re.fullmatch(r"[A-Za-z0-9.+:-]{1,160}",name):raise ValueError("package name")
        if status[1]=="i":installed.append((name,version(v)))
    if len(installed)>20000:raise ValueError("package bound")
    d["dpkg_query_installed"]=len(installed)
    d["installed_count_matched"]=d["installed"]==len(installed)
    d["manifest_sha256"]=hashlib.sha256(canon(sorted(installed))).hexdigest()
    m=json.loads(run([ucli,"package","detect"]))
    if m.get("executed") is not False or not isinstance(m["available"],list) or any(x not in MANAGERS for x in m["available"]):raise ValueError("package managers")
    d["managers"]=sorted(set(m["available"]))
    return d
def services(server):
    return native(server,["service","inspect"],"loaded_system_service_units",("total","active","inactive","failed","transitioning","other","not_loaded"))
def docker():
    if not Path("/usr/bin/docker").exists():return {"installed":False}
    client=run(["/usr/bin/docker","--version"])
    m=re.match(r"Docker version ([^,]+),",client)
    if not m:raise ValueError("client version")
    result={"installed":True,"client_version":version(m[1]),"local_runtime":"unavailable"}
    try:
        if not stat.S_ISSOCK(Path("/var/run/docker.sock").stat().st_mode):return result
        base=["/usr/bin/docker","--host","unix:///var/run/docker.sock"]
        v=version(run(base+["version","--format","{{.Server.Version}}"]).strip())
        states=run(base+["ps","-a","--format","{{.State}}"]).splitlines()
        if len(states)>10000 or any(x not in STATES for x in states):raise ValueError("container states")
        result.update(local_runtime="observed",server_version=v,containers={k:states.count(k) for k in STATES})
    except (OSError,ValueError,subprocess.SubprocessError):pass
    return result
def podman():
    if not Path("/usr/bin/podman").exists():return {"installed":False}
    raw=run(["/usr/bin/podman","--version"]).strip()
    if not raw.startswith("podman version "):raise ValueError("podman version")
    return {"installed":True,"client_version":version(raw.split()[-1]),"runtime_inventory":"not_probed_to_avoid_initialization"}
def collect(a):
    server=pinned(a.server,a.server_sha)
    return {"schema":1,"kind":"extended-inventory-preview","slot":a.slot,"observed_at":now().isoformat(),"identity_attested":False,"sections":{
        "hardware":probe(hardware),"packages":probe(lambda:packages(server,a.ucli)),"system_services":probe(lambda:services(server)),
        "docker":probe(docker),"podman":probe(podman),"goreecloud_containers":{"state":"not_qualified"}}}
def exact(d,keys):
    if type(d) is not dict or set(d)!=set(keys):raise ValueError("unexpected data fields")

def validate_data(k,d):
    if k=="hardware":
        exact(d,("architecture","cpu_model","logical_cpus","threads_per_core","cores_per_socket","sockets","disks"))
        version(d["architecture"])
        if not isinstance(d["cpu_model"],str) or not re.fullmatch(r"[A-Za-z0-9 ()@.,_+/-]{1,160}",d["cpu_model"]):raise ValueError("model")
        for key in ("logical_cpus","threads_per_core","cores_per_socket","sockets"):
            if number(d[key])==0:raise ValueError("cpu topology")
        if type(d["disks"]) is not list or len(d["disks"])>64:raise ValueError("disk bound")
        for x in d["disks"]:
            exact(x,("bytes","rotational_reported","transport"));number(x["bytes"])
            if type(x["rotational_reported"]) is not bool or x["transport"] not in (None,"usb","nvme","sata","sas","scsi","virtio","ata","mmc"):raise ValueError("disk")
    elif k=="packages":
        fields=("records","installed","residual_config","transitional","reinstall_required","held_selections","dpkg_query_installed")
        exact(d,(*fields,"installed_count_matched","manifest_sha256","managers"))
        counts(d,fields)
        if d["installed"]>d["records"] or type(d["installed_count_matched"]) is not bool or d["installed_count_matched"]!=(d["installed"]==d["dpkg_query_installed"]):raise ValueError("package count")
        if not isinstance(d["manifest_sha256"],str) or not re.fullmatch(r"[0-9a-f]{64}",d["manifest_sha256"]):raise ValueError("package digest")
        if type(d["managers"]) is not list or any(x not in MANAGERS for x in d["managers"]) or d["managers"]!=sorted(set(d["managers"])):raise ValueError("managers")
    elif k=="system_services":
        fields=("total","active","inactive","failed","transitioning","other","not_loaded")
        exact(d,fields);counts(d,fields)
        if d["total"]!=sum(d[x] for x in ("active","inactive","failed","transitioning","other")) or d["not_loaded"]>d["total"]:raise ValueError("service counts")
    elif k in ("docker","podman"):
        if d.get("installed") is False:exact(d,("installed",));return
        if d.get("installed") is not True:raise ValueError("installation")
        version(d["client_version"])
        if k=="podman":
            exact(d,("installed","client_version","runtime_inventory"))
            if d["runtime_inventory"]!="not_probed_to_avoid_initialization":raise ValueError("scope")
        elif d.get("local_runtime")=="observed":
            exact(d,("installed","client_version","local_runtime","server_version","containers"));version(d["server_version"])
            exact(d["containers"],STATES);counts(d["containers"],STATES)
        else:
            exact(d,("installed","client_version","local_runtime"))
            if d["local_runtime"]!="unavailable":raise ValueError("runtime")
    else:raise ValueError("unqualified section")

def validate(o,slot,at):
    if type(o) is not dict or set(o)!={"schema","kind","slot","observed_at","identity_attested","sections"} or type(o["schema"]) is not int or o["schema"]!=1 or o["kind"]!="extended-inventory-preview" or o["slot"]!=slot or o["identity_attested"] is not False or not 0<=age(o["observed_at"],at)<=7200:raise ValueError("scope")
    sections=o["sections"]
    if set(sections)!={"hardware","packages","system_services","docker","podman","goreecloud_containers"}:raise ValueError("sections")
    # Strict exact envelope and bounded signed projection; collectors own fixed data shape.
    for k,v in sections.items():
        if type(v) is not dict or v.get("state") not in ("observed","unavailable_or_invalid","not_qualified") or set(v)!=({"state","data"} if v.get("state")=="observed" else {"state"}):raise ValueError("section")
        if v.get("state")=="observed":validate_data(k,v["data"])
        if k=="goreecloud_containers" and v["state"]!="not_qualified":raise ValueError("unqualified runtime")
    if len(canon(o))>32768:raise ValueError("size")
    return o
def publish(a):
    o=validate(collect(a),a.slot,now());write(a.output,o)
    k=Path(a.key);private_dir(k.parent);s=k.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:raise ValueError("key")
    sig=subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(k),"-n",NS],input=challenge(o).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=8,check=True,env=ENV).stdout.decode("ascii")
    raw=canon({"observation":o,"signature":sig})+b"\n"
    dest=mounted(a.mount,a.receipts,a.fstype,a.mount_uuid)/NAME
    if dest.exists() or dest.is_symlink():
        old=json.loads(bounded(dest,True))["observation"]
        if dt.datetime.fromisoformat(old["observed_at"])>=dt.datetime.fromisoformat(o["observed_at"]):raise ValueError("rollback")
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=dest.parent,prefix=".extended-inventory-",delete=False) as f:
            tmp=Path(f.name);f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,dest)
        fd=os.open(dest.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
        if bounded(dest,True)!=raw:raise ValueError("readback")
    finally:
        if tmp is not None and tmp.exists():tmp.unlink()
    return 0 if all(v["state"]=="observed" for k,v in o["sections"].items() if k!="goreecloud_containers") else 3
def aggregate(a):
    expected_mount(a.fstype,a.mount_uuid)
    from inventory_policy_binding import resolve
    bindings,policy=resolve(a,{"home-server":(a.home_key,a.home_pin),"vps-ecosystem":(a.vps_key,a.vps_pin)})
    pw=pinned(a.passwordless,a.passwordless_sha);rows=[];marks={}
    from inventory_journal import load
    if a.output.exists() or a.output.is_symlink():
        prior,_=load(a.output)
        if prior.get("kind")!="extended-fleet-preview" or prior.get("schema")!=1:raise ValueError("prior scope")
        marks=dict(prior.get("watermarks",{}))
        if not marks:
            for row in prior["hosts"]:
                if row.get("state")=="signature_matched":
                    old=row["observation"];marks[row["slot"]]={"observed_at":old["observed_at"],"digest":challenge(old)}
        if not set(marks)<=set(SLOTS):raise ValueError("watermarks")
    for slot,path in zip(SLOTS,(a.home,a.vps)):
        key,pin=bindings[slot]
        row={"slot":slot,"state":"unavailable_or_invalid"}
        try:
            e=json.loads(bounded(mounted(a.mount,path,a.fstype,a.mount_uuid)/NAME,True))
            if set(e)!={"observation","signature"}:raise ValueError("envelope")
            o=validate(e["observation"],slot,now());sig=e["signature"]
            if not isinstance(sig,str) or len(sig)>16384:raise ValueError("signature")
            data=(challenge(o)+"\n"+public_key(key,pin)+"\n"+sig).encode("ascii")
            p=subprocess.run([pw,"--json","proof","verify"],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=True,env=ENV)
            if json.loads(p.stdout)!={"schema":1,"status":"signature_matches_supplied_tuple","freshness_verified":False,"trusted":False,"authorized":False}:raise ValueError("proof")
            mark={"observed_at":o["observed_at"],"digest":challenge(o)}
            old=marks.get(slot)
            if old:
                t=dt.datetime.fromisoformat(mark["observed_at"]);last=dt.datetime.fromisoformat(old["observed_at"])
                if t<last or (t==last and mark!=old):raise ValueError("rollback or mutation")
            marks[slot]=mark
            row.update(state="signature_matched",observation=o)
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):pass
        rows.append(row)
    report={"schema":1,"kind":"extended-fleet-preview","evaluated_at":now().isoformat(),"identity_attested":False,"hosts":rows,"watermarks":marks}
    if policy is not None:report["trust_policy"]=policy
    write(a.output,report)
    return 0 if all(r["state"]=="signature_matched" for r in rows) else 3
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="mode",required=True)
    c=sub.add_parser("collect");g=sub.add_parser("aggregate")
    for x in (c,g):
        for n in ("mount","output"):x.add_argument("--"+n,required=True,type=Path)
    for n in ("server","server-sha","ucli","key","receipts"):c.add_argument("--"+n,required=True)
    c.add_argument("--slot",choices=SLOTS,required=True)
    add_mount_arguments(c);add_mount_arguments(g,"fuseblk")
    for n in ("home","vps"):g.add_argument("--"+n,type=Path,required=True)
    for n in ("home-key","vps-key"):g.add_argument("--"+n,type=Path)
    for n in ("passwordless","passwordless-sha"):g.add_argument("--"+n,required=True)
    for n in ("home-pin","vps-pin"):g.add_argument("--"+n)
    from inventory_policy_binding import add_arguments
    add_arguments(g)
    a=p.parse_args()
    try:
        code=publish(a) if a.mode=="collect" else aggregate(a)
        print("extended inventory readback verified");return code
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as error:p.exit(1,f"extended inventory refused ({refusal(error)})\n")
if __name__=="__main__":raise SystemExit(main())
