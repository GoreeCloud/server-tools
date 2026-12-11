import copy,datetime as dt, pathlib,sys,types
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
import candidate_evidence as c
def reject(fn):
    try:fn()
    except ValueError:return
    raise AssertionError("expected rejection")
now=dt.datetime(2026,12,11,tzinfo=dt.timezone.utc)
lock="a"*64
packages={("fixture","1.0")}
a={"schema":1,"source":c.advisory.URL,"checked_at":now.isoformat(),"cargo_lock_sha256":lock,"scope":"all_locked_public_crates_io_versions","packages_checked":1,"packages_with_matches":0,"results":[{"name":"fixture","version":"1.0","advisory_ids":[]}],"response_sha256":"b"*64,"status":"no_matches_returned","comprehensive_audit":False,"candidate_qualified":False}
assert c.validate_advisory(a,lock,packages,now)["state"]=="fresh_unsigned_observation"
for k,v in [("checked_at",(now-dt.timedelta(hours=25)).isoformat()),("checked_at",(now+dt.timedelta(seconds=1)).isoformat()),("cargo_lock_sha256","c"*64),("packages_checked",2),("candidate_qualified",True),("packages_with_matches",1),("results",[])]:
    b=copy.deepcopy(a);b[k]=v;reject(lambda:c.validate_advisory(b,lock,packages,now))
b=copy.deepcopy(a);b["results"][0]["advisory_ids"]=["RUSTSEC-2026-0001"];b["packages_with_matches"]=1;b["status"]="matches_require_review"
assert c.validate_advisory(b,lock,packages,now)["state"]=="review_required"
m={"schema":1,"source_commit":"a"*40,"cargo_lock_sha256":lock,"target":"x86_64-unknown-linux-gnu","rustc":"rustc 1.85.0 fixture","cargo":"cargo 1.85.0 fixture","source_date_epoch":1,"scope":"same_host_two_clean_builds_distinct_source_and_target_paths","binary_manifests":{k:{"bytes":64,"sha256":"c"*64} for k in ("gc-server","gc-serverd")},"byte_identity_verified":True,"independent_host_verified":False,"signed_provenance":False,"candidate_qualified":False}
assert c.check_manifests(m,copy.deepcopy(m),"a"*40,lock,1)["state"]=="matching_unsigned_observations"
reject(lambda:c.check_manifests(m,m,"b"*40,lock,1))
reject(lambda:c.check_manifests(m,m,"a"*40,"d"*64,1))
reject(lambda:c.check_manifests(m,m,"a"*40,lock,2))
assert len(c.FIXED_BLOCKERS)==10
print("Candidate evidence: stale/future/incomplete advisory, mismatched revision and unsigned evidence boundaries passed")

arm=copy.deepcopy(m);arm["target"]="aarch64-unknown-linux-gnu"
assert c.check_manifests(arm,arm,"a"*40,lock,1,"aarch64-unknown-linux-gnu")["target"]=="aarch64-unknown-linux-gnu"
reject(lambda:c.check_manifests(arm,arm,"a"*40,lock,1))
reject(lambda:c.check_manifests(m,m,"a"*40,lock,1,"aarch64-unknown-linux-gnu"))
print("Candidate separate ARM64 evidence scope fixtures passed")
