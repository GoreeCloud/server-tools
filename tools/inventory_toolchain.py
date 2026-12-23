"""Four-tool inventory readiness projection; no authentication or access grants."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from inventory_exchange import private_dir, validate, replace
from inventory_admission import evaluate, add_policy_arguments, expected_policy

MAX_AGE = 1800
# Headless caps its isolated unit at 45 seconds. A busy host often needs more
# than 20, and the caller must outlast the worker and its five-second grace.
BROWSER_SECONDS = 40
BROWSER_CALL_SECONDS = 50
HEX = re.compile(r"[0-9a-f]{64}")

def read_aggregate(path, now):
    p = Path(path)
    private_dir(p.parent)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1:
            raise ValueError("unsafe aggregate")
        raw = f.read(65537)
    if len(raw) > 65536:
        raise ValueError("oversize aggregate")
    obj = json.loads(raw)
    if obj.get("kind") != "private-fleet-inventory" or obj.get("schema_version") != 1:
        raise ValueError("aggregate schema")
    timestamp = dt.datetime.fromisoformat(obj["evaluated_at"])
    if timestamp.tzinfo is None or (timestamp-now).total_seconds() > 60:
        raise ValueError("aggregate timestamp")
    if [r["slot"] for r in obj["hosts"]] != ["home-server","vps-ecosystem"]:
        raise ValueError("unexpected enrollment")
    rows = []
    for r in obj["hosts"]:
        row = {"slot": r["slot"], "state": "unavailable", "online_attested": False}
        if "observation" in r:
            observation = validate(r["observation"], r["slot"])
            age = max(0, int((now-dt.datetime.fromisoformat(observation["observed_at"])).total_seconds()))
            row.update(state="stale" if age>MAX_AGE else "fresh", age_seconds=age, observation=observation)
        elif r.get("state") in ("missing","invalid","unavailable"):
            row["state"] = r["state"]
        else:
            raise ValueError("invalid aggregate row")
        rows.append(row)
    return rows, hashlib.sha256(raw).hexdigest(), max(0,int((now-timestamp).total_seconds()))

def pinned(path, digest):
    p = Path(path)
    if not p.is_absolute() or not HEX.fullmatch(digest):
        raise ValueError("explicit absolute binary and SHA-256 required")
    s = p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o022 or not os.access(p,os.X_OK):
        raise ValueError("unsafe binary")
    with p.open("rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!=digest:
            raise ValueError("binary digest mismatch")
    return str(p)

def run(binary, args, cwd=None, timeout=15):
    if not Path(binary).is_absolute():
        raise ValueError("absolute command required")
    # Only selected environment required by reviewed local runtime. No tokens or arbitrary inputs.
    env={k:os.environ[k] for k in ("HOME","PATH","XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS","LANG","LC_ALL") if k in os.environ}
    p=subprocess.run([binary,*args],cwd=cwd,env=env,stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=timeout)
    if len(p.stdout)>65536:
        raise ValueError("oversize evidence")
    return json.loads(p.stdout)

def probe(name, function):
    try:
        return {"tool":name,"state":"verified_local_preview",**function()}
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        return {"tool":name,"state":"unavailable_or_invalid"}

def server_probe(binary, digest, read=run):
    p=pinned(binary,digest)
    x=read(p,("host","snapshot"))
    if x.get("schema")!=1 or x.get("identity_included") is not False:
        raise ValueError("unexpected Server Tools evidence")
    return {"capability":"native_host_snapshot","host_identity_attested":False}

def ucli_probe(binary, read=run):
    x=read(binary,("system","info"))
    if x.get("os")!="Linux" or type(x.get("logical_cpus")) is not int or x["logical_cpus"]<1:
        raise ValueError("unexpected UCLI evidence")
    return {"capability":"system_info","host_identity_attested":False}

def headless_probe(binary,digest,cwd,read=run):
    p=pinned(binary,digest)
    result=read(p,("fixture","--isolated","--timeout",f"{BROWSER_SECONDS}s"),cwd=cwd,timeout=BROWSER_CALL_SECONDS)
    iso=result.get("isolation",{})
    if (result.get("scope")!="fixed-fixture-only" or result.get("engine")!="chromium"
        or result.get("state")!="verified" or result.get("before")!="ready"
        or result.get("playwright")!="1.65.2" or iso.get("network")!="loopback-only"
        or any(iso.get(k) is not True for k in ("rootReadOnly","homePrivateTmpfs","homeMasked","checkoutHidden","runtimeReadOnly","scratchWritable","noNewPrivileges"))):
        raise ValueError("unqualified browser receipt")
    return {"capability":"isolated_synthetic_browser_fixture","production_service_health_verified":False,
            "arbitrary_navigation_authorized":False}

def passwordless_probe(binary,digest,read=run):
    p=pinned(binary,digest)
    status=read(p,("--json","status"))
    doctor=read(p,("--json","doctor"))
    if (status.get("schema")!=1 or status.get("authentication")!="not_implemented"
        or status.get("host_mutation") is not False or doctor.get("schema")!=1
        or doctor.get("scope")!="fixed_path_metadata_only" or doctor.get("usable_or_trusted") is not False):
        raise ValueError("unexpected passwordless evidence")
    return {"capability":"local_credential_metadata_diagnostics","authentication_implemented":False,
            "host_identity_attested":False,"access_authorized":False}

def make_report(a):
    now=dt.datetime.now(dt.timezone.utc)
    rows,digest,age=read_aggregate(a.aggregate,now)
    started=now
    tools=[
        probe("server-tools",lambda:server_probe(a.server,a.server_sha)),
        probe("ucli-tools",lambda:ucli_probe(a.ucli)),
        probe("headless",lambda:headless_probe(a.headless,a.headless_sha,a.headless_cwd)),
        probe("passwordless",lambda:passwordless_probe(a.passwordless,a.passwordless_sha)),
    ]
    now=dt.datetime.now(dt.timezone.utc)
    # Recompute freshness after the bounded probes; never label a stale input fresh.
    for row in rows:
        if "observation" in row:
            row["age_seconds"]=max(0,int((now-dt.datetime.fromisoformat(row["observation"]["observed_at"])).total_seconds()))
            row["state"]="stale" if row["age_seconds"]>MAX_AGE else "fresh"
    age+=max(0,int((now-started).total_seconds()))
    admission=evaluate(a.signature_status,rows,digest,now,expected_policy(a))
    complete=admission['admitted'] and age<=MAX_AGE and all(r["state"]=="fresh" and r["observation"]["capacity_crosscheck"]=="matched" for r in rows) and all(t["state"]=="verified_local_preview" for t in tools)
    return {"schema_version":1,"kind":"private-fleet-inventory","evaluated_at":now.isoformat(),
            "max_age_seconds":MAX_AGE,"identity_attested":False,"hosts":rows,
            "toolchain":{"schema_version":1,"scope":"home-server-local-readiness-and-fleet-observations",
                         "aggregate_sha256":digest,"aggregate_age_seconds":age,"probes":tools,
                         "local_readiness_complete":complete,"signature_admission":admission,"production_authentication_verified":False,
                         "production_browser_workflows_verified":False,"remote_execution_authorized":False}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("aggregate","output","server","server-sha","ucli","headless","headless-sha","headless-cwd","passwordless","passwordless-sha","signature-status"):
        p.add_argument("--"+name,required=True)
    add_policy_arguments(p)
    a=p.parse_args()
    try:
        if Path(a.aggregate).resolve()==Path(a.output).resolve():
            raise ValueError("separate report required")
        result=make_report(a)
        replace(a.output,result)
        print("four-tool inventory readiness report readback verified")
        return 0 if result["toolchain"]["local_readiness_complete"] else 3
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        p.exit(1,"toolchain inventory report failed; inspect private state\n")
if __name__=="__main__":
    raise SystemExit(main())
