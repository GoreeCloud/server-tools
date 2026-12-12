"""Independent inventory watchdog; produces local health evidence, never sends alerts."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
from inventory_admission import evaluate, age, policy_matches, add_policy_arguments, expected_policy
from inventory_journal import load, write
from inventory_toolchain import read_aggregate

def capacity_band(x):
    if type(x) is not int or not 0<=x<=100:return "unknown"
    return "emergency" if x>=95 else "critical" if x>=90 else "warning" if x>=80 else "normal"

def assess(state,at,expected=None):
    issues=[];sample=None;bands={}
    try:
        report,raw=load(state/"fleet-toolchain-current.json")
        rows,report_sha,report_age=read_aggregate(state/"fleet-toolchain-current.json",at)
        if report_sha!=hashlib.sha256(raw).hexdigest():raise ValueError("changed report")
        sample=report["evaluated_at"]
        if not 0<=age(sample,at)<=1800:issues.append("report_stale_or_future")
        tool=report["toolchain"]
        admission=evaluate(state/"fleet-signatures-current.json",rows,tool["aggregate_sha256"],at,expected)
        embedded=tool.get("signature_admission",{})
        if not admission["admitted"] or embedded.get("admitted") is not True or embedded.get("status_sha256")!=admission.get("status_sha256") or not policy_matches(embedded,expected):
            issues.append("signature_not_admitted")
        probes=tool["probes"]
        names=("server-tools","ucli-tools","headless","passwordless")
        if [p["tool"] for p in probes]!=list(names):raise ValueError("unexpected tools")
        for p in probes:
            if p["state"]!="verified_local_preview":issues.append(p["tool"]+"_unavailable")
        if tool.get("local_readiness_complete") is not True:issues.append("coordinator_incomplete")
        for row in rows:
            slot=row["slot"];o=row.get("observation",{})
            if row["state"]!="fresh" or not 0<=age(o["observed_at"],at)<=1800:issues.append(slot+"_stale")
            if o.get("capacity_crosscheck")!="matched":issues.append(slot+"_capacity_unmatched")
            bands[slot]=capacity_band(o.get("root_use_percent")) if admission["admitted"] else "unknown"
        try:
            journal,_=load(state/"fleet-journal.json")
            q=journal["publication_preview"]
            if journal.get("kind")!="private-inventory-journal" or not 0<=age(journal["evaluated_at"],at)<=1800 or q.get("source_sha256")!=report_sha or q.get("signature_admitted") is not True or not policy_matches(q,expected):
                issues.append("journal_not_current")
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            issues.append("journal_unavailable")
    except (OSError,ValueError,KeyError,TypeError,AttributeError,OverflowError):
        issues.append("report_unavailable_or_invalid")
    result={"sample":sample,"issues":sorted(set(issues)),"capacity_bands":bands}
    if expected is not None:result["trust_policy"]=expected
    return result

def transition(previous,current):
    # Report a fault immediately; require two distinct healthy report timestamps for recovery.
    old=previous.get("transition",{})
    active=old.get("active_issues",[])
    observed=current["issues"]
    if observed:
        return {"active_issues":observed,"recovery_samples":0,"last_healthy_sample":None,
                "event":"fault_changed" if active!=observed else "unchanged"}
    if not active:
        return {"active_issues":[],"recovery_samples":0,"last_healthy_sample":None,"event":"healthy"}
    n=old.get("recovery_samples",0);last=old.get("last_healthy_sample")
    if current["sample"] is not None and current["sample"]!=last:
        n+=1;last=current["sample"]
    if n>=2:return {"active_issues":[],"recovery_samples":0,"last_healthy_sample":None,"event":"recovered"}
    return {"active_issues":active,"recovery_samples":n,"last_healthy_sample":last,"event":"recovery_pending"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state",type=Path,required=True)
    add_policy_arguments(p)
    a=p.parse_args()
    out=a.state/"fleet-health-current.json"
    try:
        old={}
        if out.exists() or out.is_symlink():
            old,_=load(out)
            if old.get("kind")!="private-inventory-health":raise ValueError("unexpected output")
        now=dt.datetime.now(dt.timezone.utc)
        current=assess(a.state,now,expected_policy(a));t=transition(old,current)
        record={"schema_version":1,"kind":"private-inventory-health","evaluated_at":now.isoformat(),
                **current,"transition":t,"notification_delivery":"not_configured","identity_attested":False}
        write(out,record)
        print("inventory watchdog readback verified",t["event"])
        return 3 if t["active_issues"] else 0
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        p.exit(1,"inventory watchdog failed\n")
if __name__=="__main__":raise SystemExit(main())
