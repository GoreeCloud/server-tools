#!/usr/bin/env python3
"""Compare two unsigned build manifests, without asserting their origin."""
import argparse
import json
import os
import stat
import pathlib
import re

KEYS={"schema","source_commit","cargo_lock_sha256","target","rustc","cargo","source_date_epoch","scope","binary_manifests","byte_identity_verified","independent_host_verified","signed_provenance","candidate_qualified"}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate manifest key")
        d[k]=v
    return d
def validate(d):
    require(isinstance(d,dict) and set(d)==KEYS,"unexpected manifest shape")
    require(type(d["schema"]) is int and d["schema"]==1,"schema mismatch")
    require(d["target"] in ("x86_64-unknown-linux-gnu","aarch64-unknown-linux-gnu") and d["scope"]=="same_host_two_clean_builds_distinct_source_and_target_paths","scope mismatch")
    for k,n in [("source_commit",40),("cargo_lock_sha256",64)]:
        require(isinstance(d[k],str) and re.fullmatch("[0-9a-f]{"+str(n)+"}",d[k]),"invalid digest")
    require(type(d["source_date_epoch"]) is int and d["source_date_epoch"]>0,"invalid source epoch")
    for k in ("rustc","cargo"):
        require(isinstance(d[k],str) and d[k].startswith(k+" 1.85.0 ") and len(d[k])<=128,"toolchain mismatch")
    require(d["byte_identity_verified"] is True and all(d[k] is False for k in ("independent_host_verified","signed_provenance","candidate_qualified")),"unqualified manifest flags")
    b=d["binary_manifests"]
    require(isinstance(b,dict) and set(b)=={"gc-server","gc-serverd"},"binary set mismatch")
    for v in b.values():
        require(isinstance(v,dict) and set(v)=={"bytes","sha256"},"binary shape mismatch")
        require(type(v["bytes"]) is int and 0<v["bytes"]<=64*1024*1024,"invalid size")
        require(isinstance(v["sha256"],str) and re.fullmatch("[0-9a-f]{64}",v["sha256"]),"invalid binary digest")
    return d
MAX_MANIFEST_BYTES=16384
def identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read_bytes(path, limit=MAX_MANIFEST_BYTES):
    p=pathlib.Path(path)
    before=p.lstat()
    require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=limit,"unsafe manifest file")
    require(hasattr(os,"O_NOFOLLOW") and hasattr(os,"O_NONBLOCK"),"unsupported safe file open")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        opened=os.fstat(fd)
        require(stat.S_ISREG(opened.st_mode) and identity(opened)==identity(before),"changed manifest file")
        with os.fdopen(fd,"rb",closefd=False) as stream:
            raw=stream.read(limit+1)
        require(len(raw)==opened.st_size and len(raw)<=limit
                and identity(os.fstat(fd))==identity(opened)
                and identity(p.lstat())==identity(before),"changed manifest file")
    finally:
        os.close(fd)
    return raw

def decode(raw):
    require(0<len(raw)<=MAX_MANIFEST_BYTES,"invalid manifest size")
    try:
        return validate(json.loads(raw.decode("utf-8"),object_pairs_hook=unique))
    except RecursionError:
        raise ValueError("invalid manifest nesting") from None
def read(path):
    return decode(read_bytes(path))

def compare(a,b):
    validate(a);validate(b)
    require(a==b,"manifest mismatch")
    return {"schema":1,"status":"matching_unsigned_manifests","source_commit":a["source_commit"],"target":a["target"],"cargo_lock_sha256":a["cargo_lock_sha256"],"binary_manifests":a["binary_manifests"],"manifest_values_match":True,"independent_origin_authenticated":False,"signed_provenance":False,"candidate_qualified":False}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("first");p.add_argument("second");args=p.parse_args()
    try:print(json.dumps(compare(read(args.first),read(args.second)),indent=2,sort_keys=True))
    except (ValueError,OSError,TypeError) as exc:raise SystemExit("Manifest comparison refused: "+str(exc))
