"""Owner-local offline APT candidate evidence; never refresh, install or authorize updates."""
import argparse
import datetime as dt
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import json
from inventory_toolchain import pinned
from inventory_journal import write

NAMES=("docker.io","docker-ce","docker-ce-cli","containerd","containerd.io","runc","podman")
STATES=("equal","newer_candidate","older_candidate","no_candidate")
MAX_ENTRIES=4096

def version(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9.+~:-]{1,120}",value):
        raise ValueError("invalid package version")
    return value

def classify(installed,candidate,compare):
    if candidate is None:return "no_candidate"
    result=compare(version(candidate),version(installed))
    return "newer_candidate" if result>0 else "older_candidate" if result<0 else "equal"

def scan_cache(cache,compare):
    totals={s:0 for s in STATES}
    manifest=[]
    for p in cache:
        if not p.is_installed:continue
        i=version(p.installed.version);v=version(p.candidate.version) if p.candidate is not None else None
        state=classify(i,v,compare);totals[state]+=1
        if len(manifest)>=20000:raise ValueError("package count bound")
        name=p.fullname
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9.+:-]{1,160}",name):raise ValueError("package identity format")
        manifest.append((name,i,v,state))
    selected={}
    for name in NAMES:
        if name not in cache:continue
        p=cache[name]
        if not p.is_installed:continue
        i=version(p.installed.version);v=version(p.candidate.version) if p.candidate is not None else None
        selected[name]={"installed":i,"cached_candidate":v,"state":classify(i,v,compare)}
    digest=hashlib.sha256(json.dumps(sorted(manifest),separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()
    return {"installed":sum(totals.values()),"candidate_states":totals,"selected_container_packages":selected,"candidate_manifest_sha256":digest}

def index_snapshot(root,at):
    rows=[];mtimes=[];releases=0;packages=0
    with os.scandir(root) as entries:
        for index,e in enumerate(entries):
            if index>=MAX_ENTRIES:raise ValueError("index bound")
            if e.name.endswith(("_InRelease","_Release")):kind="release"
            elif re.search(r"_Packages(?:\.[A-Za-z0-9]+)?$",e.name):kind="packages"
            else:continue
            s=e.stat(follow_symlinks=False)
            if not stat.S_ISREG(s.st_mode):raise ValueError("unsafe index")
            rows.append((e.name,s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns))
            mtimes.append(s.st_mtime)
            if kind=="release":releases+=1
            else:packages+=1
    if not rows:raise ValueError("no index files")
    metadata={"release_index_files":releases,"package_index_files":packages,
              "oldest_index_mtime":dt.datetime.fromtimestamp(min(mtimes),dt.timezone.utc).isoformat(),
              "newest_index_mtime":dt.datetime.fromtimestamp(max(mtimes),dt.timezone.utc).isoformat(),
              "newest_index_mtime_age_seconds":max(0,int(at.timestamp()-max(mtimes))),
              "future_index_mtime":max(mtimes)>at.timestamp()+60,"mtime_is_freshness_hint_only":True}
    return metadata,sorted(rows)

def stat_token(path):
    s=Path(path).lstat()
    if not stat.S_ISREG(s.st_mode):raise ValueError("unsafe dpkg status")
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def collect(a):
    import apt,apt_pkg
    at=dt.datetime.now(dt.timezone.utc)
    meta,before=index_snapshot("/var/lib/apt/lists",at)
    status_before=stat_token("/var/lib/dpkg/status")
    server=pinned(a.server,a.server_sha)
    native=subprocess.run([server,"update","native"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=15)
    if len(native.stdout)>65536:raise ValueError("native output")
    n=json.loads(native.stdout)
    if n.get("scope")!="local_dpkg_status_database" or n.get("schema")!=1 or n.get("packages_modified") is not False or type(n.get("installed")) is not int:raise ValueError("native scope")
    apt_pkg.init_config()
    apt_pkg.config.set("Dir::Cache::pkgcache","")
    apt_pkg.config.set("Dir::Cache::srcpkgcache","")
    cache=apt.Cache(memonly=True)
    result=scan_cache(cache,apt_pkg.version_compare)
    _,after=index_snapshot("/var/lib/apt/lists",dt.datetime.now(dt.timezone.utc))
    if before!=after or status_before!=stat_token("/var/lib/dpkg/status"):raise ValueError("inputs changed during observation")
    result["native_dpkg_installed"]=n["installed"]
    result["installed_count_matched"]=n["installed"]==result["installed"]
    return {"schema":1,"kind":"offline-package-candidate-preview","slot":a.slot,"evaluated_at":dt.datetime.now(dt.timezone.utc).isoformat(),
            "metadata":meta,**result,"repository_refreshed":False,"latest_versions_verified":False,
            "security_updates_assessed":False,"dependency_solution_verified":False,"execution_authorized":False,"packages_modified":False}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--slot",required=True,choices=("home-server","vps-ecosystem"))
    p.add_argument("--server",required=True);p.add_argument("--server-sha",required=True)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    try:
        result=collect(a);write(a.output,result)
        print("offline package candidate report readback verified")
        return 0 if result["installed_count_matched"] else 3
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,ImportError,subprocess.SubprocessError):
        p.exit(1,"offline candidate assessment refused\n")
if __name__=="__main__":raise SystemExit(main())
