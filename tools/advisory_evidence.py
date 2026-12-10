#!/usr/bin/env python3
"""Explicit online advisory query for public locked crates.io package versions."""
import datetime
import hashlib
import json
import pathlib
import re
import sys
import tomllib
import urllib.request

ROOT=pathlib.Path(__file__).resolve().parents[1]
URL="https://api.osv.dev/v1/querybatch"
LIMIT=1024*1024

def require(ok,msg):
    if not ok:
        raise ValueError(msg)

def parse_response(data,packages):
    require(isinstance(data,dict) and set(data)=={"results"},"unexpected response shape")
    rows=data["results"]
    require(isinstance(rows,list) and len(rows)==len(packages),"incomplete query results")
    out=[]
    for p,row in zip(packages,rows):
        require(isinstance(row,dict) and set(row)<= {"vulns","next_page_token"} and not row.get("next_page_token"),"unsupported or paginated results")
        matches=row.get("vulns",[])
        require(isinstance(matches,list) and len(matches)<=1000,"invalid advisory list")
        ids=set()
        for m in matches:
            require(isinstance(m,dict) and set(m)=={"id","modified"},"invalid advisory metadata")
            require(isinstance(m["id"],str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",m["id"]),"invalid advisory ID")
            require(isinstance(m["modified"],str) and len(m["modified"])<=64,"invalid modification time")
            dt=datetime.datetime.fromisoformat(m["modified"].replace("Z","+00:00"))
            require(dt.tzinfo is not None and m["id"] not in ids,"invalid or duplicate advisory")
            ids.add(m["id"])
        out.append({"name":p["name"],"version":p["version"],"advisory_ids":sorted(ids)})
    return out

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def run():
    raw=(ROOT/"Cargo.lock").read_bytes()
    rows=tomllib.loads(raw.decode())["package"]
    packages=sorted((p for p in rows if "source" in p),key=lambda p:(p["name"],p["version"]))
    require(0<len(packages)<=256,"package count limit")
    for p in packages:
        require(p["source"]=="registry+https://github.com/rust-lang/crates.io-index","unreviewed source")
        require(re.fullmatch(r"[A-Za-z0-9_-]+",p["name"]) and re.fullmatch(r"[A-Za-z0-9.+-]+",p["version"]),"invalid package")
    queries=[{"package":{"name":p["name"],"ecosystem":"crates.io"},"version":p["version"]} for p in packages]
    req=urllib.request.Request(URL,data=json.dumps({"queries":queries}).encode(),headers={"Content-Type":"application/json","Accept":"application/json"},method="POST")
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=30) as response:
        require(response.status==200,"advisory service unavailable")
        raw_response=response.read(LIMIT+1)
    require(len(raw_response)<=LIMIT,"response size limit")
    results=parse_response(json.loads(raw_response),packages)
    matched=sum(bool(p["advisory_ids"]) for p in results)
    return {"schema":1,"source":URL,"checked_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),"cargo_lock_sha256":hashlib.sha256(raw).hexdigest(),"scope":"all_locked_public_crates_io_versions","packages_checked":len(results),"packages_with_matches":matched,"results":results,"response_sha256":hashlib.sha256(raw_response).hexdigest(),"status":"matches_require_review" if matched else "no_matches_returned","comprehensive_audit":False,"candidate_qualified":False}

if __name__=="__main__":
    if sys.argv[1:]!=["--query-public-versions"]:
        print("Explicit --query-public-versions required; sends only public dependency names and versions",file=sys.stderr)
        sys.exit(2)
    try:
        r=run()
    except (ValueError,OSError,KeyError,TypeError) as exc:
        print(json.dumps({"schema":1,"status":"unavailable","candidate_qualified":False,"error_type":type(exc).__name__}))
        sys.exit(2)
    print(json.dumps(r,indent=2,sort_keys=True))
    sys.exit(1 if r["packages_with_matches"] else 0)
