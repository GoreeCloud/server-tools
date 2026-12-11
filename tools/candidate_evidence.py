#!/usr/bin/env python3
"""Read-only alpha qualification assessment; never authorizes promotion."""
import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tomllib
import compare_build_manifests as manifests
import advisory_evidence as advisory

ROOT=pathlib.Path(__file__).resolve().parents[1]
MAX_AGE=dt.timedelta(hours=24)
FIXED_BLOCKERS={
    "signed_artifact_provenance":"No qualified artifact signer or authenticated provenance verifier",
    "comprehensive_security_review":"Exact-version advisory query is not a complete security audit",
    "license_compliance":"Notice collection is not full license compliance qualification",
    "sbom_schema_validation":"Independent complete schema validation not qualified",
    "arm64_runtime":"Target runtime verification not qualified",
    "execution_guard":"Subprocess containment qualification remains open",
    "mandatory_platform_integrations":"UI, Mesh, Identity, Open Sync Cloud, Wardveil and GoreeShield live acceptance not qualified",
    "official_service_identity":"Approved official icon inclusion not verified",
    "recovery_and_cutover":"Independent restore, rollback and replacement acceptance not qualified",
    "candidate_designation":"Frozen scope and authoritative Candidate designation not verified",
}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def validate_advisory(record,lock_hash,packages,now):
    expected={"schema","source","checked_at","cargo_lock_sha256","scope","packages_checked","packages_with_matches","results","response_sha256","status","comprehensive_audit","candidate_qualified"}
    require(isinstance(record,dict) and set(record)==expected,"unexpected advisory record shape")
    require(type(record["schema"]) is int and record["schema"]==1 and record["source"]==advisory.URL and record["scope"]=="all_locked_public_crates_io_versions","advisory scope mismatch")
    require(record["cargo_lock_sha256"]==lock_hash,"advisory lock mismatch")
    require(record["comprehensive_audit"] is False and record["candidate_qualified"] is False,"unsupported advisory qualification")
    require(isinstance(record["response_sha256"],str) and re.fullmatch("[0-9a-f]{64}",record["response_sha256"]),"invalid response hash")
    checked=dt.datetime.fromisoformat(record["checked_at"])
    require(checked.tzinfo is not None and dt.timedelta(0)<=now-checked<=MAX_AGE,"stale or future advisory result")
    rows=record["results"]
    require(isinstance(rows,list) and len(rows)==len(packages) and type(record["packages_checked"]) is int and record["packages_checked"]==len(packages),"incomplete advisory results")
    seen=set();matched=0
    for row in rows:
        require(isinstance(row,dict) and set(row)=={"name","version","advisory_ids"},"invalid advisory row")
        key=(row["name"],row["version"])
        require(key in packages and key not in seen,"duplicate or unexpected advisory package")
        seen.add(key)
        ids=row["advisory_ids"]
        require(isinstance(ids,list) and len(ids)<=1000 and all(isinstance(i,str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",i) for i in ids) and len(set(ids))==len(ids),"invalid advisory IDs")
        matched+=bool(ids)
    require(type(record["packages_with_matches"]) is int and matched==record["packages_with_matches"],"advisory count mismatch")
    require(record["status"]==("matches_require_review" if matched else "no_matches_returned"),"advisory status mismatch")
    return {"state":"review_required" if matched else "fresh_unsigned_observation","packages_checked":len(rows),"packages_with_matches":matched,"origin_authenticated":False}
def check_manifests(a,b,rev,lock_hash,epoch,target="x86_64-unknown-linux-gnu"):
    require(a["target"]==target and b["target"]==target,"build evidence target mismatch")
    require(a["source_commit"]==rev and a["cargo_lock_sha256"]==lock_hash and a["source_date_epoch"]==epoch,"build evidence revision mismatch")
    manifests.compare(a,b)
    return {"state":"matching_unsigned_observations","origin_authenticated":False,"target":target,"binaries":a["binary_manifests"]}
def git(*a):
    return subprocess.check_output(["git",*a],cwd=ROOT,text=True,timeout=20).strip()
def assess(args):
    require(not git("status","--porcelain","--untracked-files=all"),"checkout not clean")
    rev=git("rev-parse","HEAD")
    epoch=int(git("show","-s","--format=%ct",rev))
    lock=(ROOT/"Cargo.lock").read_bytes()
    lock_hash=hashlib.sha256(lock).hexdigest()
    packages={(p["name"],p["version"]) for p in tomllib.loads(lock.decode())["package"] if "source" in p}
    version=tomllib.loads((ROOT/"Cargo.toml").read_text())["workspace"]["package"]["version"]
    checks={}
    for tool in ("release_evidence","license_notices"):
        r=subprocess.run([sys.executable,"-B",str(ROOT/"tools"/(tool+".py")),"check"],cwd=ROOT,timeout=120,stdout=sys.stderr)
        checks[tool]={"state":"verified_local_source" if r.returncode==0 else "blocked"}
    if args.builds:
        try:checks["binary_comparison"]=check_manifests(*(manifests.read(p) for p in args.builds),rev,lock_hash,epoch)
        except (ValueError,OSError,TypeError,KeyError):checks["binary_comparison"]={"state":"blocked","reason":"invalid or mismatched build evidence"}
    else:checks["binary_comparison"]={"state":"not_provided"}
    if args.arm64_builds:
        try:checks["arm64_binary_comparison"]=check_manifests(*(manifests.read(p) for p in args.arm64_builds),rev,lock_hash,epoch,"aarch64-unknown-linux-gnu")
        except (ValueError,OSError,TypeError,KeyError):checks["arm64_binary_comparison"]={"state":"blocked","reason":"invalid or mismatched ARM64 build evidence"}
    else:checks["arm64_binary_comparison"]={"state":"not_provided"}
    if args.query_public_versions:
        try:checks["advisory"]=validate_advisory(advisory.run(),lock_hash,packages,dt.datetime.now(dt.timezone.utc))
        except (ValueError,OSError,TypeError,KeyError):checks["advisory"]={"state":"blocked","reason":"unavailable or invalid advisory evidence"}
    else:checks["advisory"]={"state":"not_requested"}
    blockers=dict(FIXED_BLOCKERS)
    if args.schema_dir:
        try:
            import sbom_schema
            from jsonschema.exceptions import ValidationError, SchemaError, RefResolutionError
            try:
                schema_report=sbom_schema.run(pathlib.Path(args.schema_dir))
            except (ValidationError,SchemaError,RefResolutionError) as exc:
                raise ValueError("schema validation refused") from exc
            require(checks["release_evidence"]["state"]=="verified_local_source","source evidence blocked")
            checks["sbom_schema"]=schema_report
            blockers.pop("sbom_schema_validation")
        except (ImportError,ValueError,OSError,TypeError,KeyError,RecursionError):
            checks["sbom_schema"]={"state":"blocked","reason":"schema or validator unavailable or invalid"}
    else:
        checks["sbom_schema"]={"state":"not_requested"}
    # No caller-provided boolean or unsigned manifest can satisfy these gates.
    return {"schema":1,"source_commit":rev,"version":version,"cargo_lock_sha256":lock_hash,"status":"blocked","observations":checks,"unqualified_gates":blockers,"candidate_qualified":False,"promotion_authorized":False,"deployment_authorized":False}
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--builds",nargs=2,metavar=("FIRST","SECOND"))
    p.add_argument("--arm64-builds",nargs=2,metavar=("FIRST","SECOND"))
    p.add_argument("--schema-dir",help="explicit pinned CycloneDX schema directory")
    p.add_argument("--query-public-versions",action="store_true",help="explicitly query OSV with public crate names and versions")
    args=p.parse_args()
    try:report=assess(args)
    except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError):
        report={"schema":1,"status":"unavailable","candidate_qualified":False,"promotion_authorized":False,"deployment_authorized":False}
    print(json.dumps(report,indent=2,sort_keys=True))
    return 2 if report["status"]=="unavailable" else 1
if __name__=="__main__":sys.exit(main())
