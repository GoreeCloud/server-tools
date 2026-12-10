#!/usr/bin/env python3
"""Collect exact upstream license and notice bytes from verified locked crates."""
import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import release_evidence as evidence

ROOT=pathlib.Path(__file__).resolve().parents[1]
DUAL=("LICENSE-APACHE","LICENSE-MIT")
FILES={
    "bitflags":DUAL,"block-buffer":DUAL,"cfg-if":DUAL,"cpufeatures":DUAL,
    "crypto-common":DUAL,"digest":DUAL,"errno":DUAL,"generic-array":("LICENSE",),
    "libc":DUAL,
    "linux-raw-sys":DUAL+("COPYRIGHT","LICENSE-Apache-2.0_WITH_LLVM-exception"),
    "rustix":DUAL+("COPYRIGHT","LICENSE-Apache-2.0_WITH_LLVM-exception"),
    "sha2":DUAL,"typenum":DUAL+("LICENSE",),"version_check":DUAL,
    "windows-link":("license-apache-2.0","license-mit"),
    "windows-sys":("license-apache-2.0","license-mit"),
}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def collect(root, names):
    result=[]
    found=set()
    for f in root.rglob("*"):
        if f.is_file() and any(k in f.name.lower() for k in ("license","licence","notice","copyright","copying","unlicense","exception")):
            found.add(f.relative_to(root).as_posix())
    require(found==set(names),"license/notice file set changed")
    for name in sorted(names):
        f=root/name
        require(f.is_file() and not f.is_symlink() and 0<f.stat().st_size<=128*1024,"unsafe license file")
        raw=f.read_bytes()
        raw.decode("utf-8")
        result.append((name,raw))
    return result
def generate():
    inv=evidence.generate()
    meta=json.loads(evidence.command("cargo","metadata","--offline","--locked","--format-version","1"))
    roots={(p["name"],p["version"]):pathlib.Path(p["manifest_path"]).parent for p in meta["packages"] if p["source"]}
    packages=[p for p in inv["packages"] if not p["workspace"]]
    require(set(FILES)=={p["name"] for p in packages},"unreviewed package set")
    out=[b"GoreeCloud Server Tools - third-party source license and notice collection\n",
         b"Scope: all locked crates, including inactive targets; upstream texts retained verbatim.\n",
         b"Not a complete legal compliance or compiled-binary composition finding.\n",
         ("Cargo.lock SHA-256: "+inv["cargo_lock_sha256"]+"\n").encode()]
    entries=[]
    for p in packages:
        name=p["name"];version=p["version"]
        files=collect(roots[(name,version)],FILES[name])
        row={"name":name,"version":version,"license_declared":p["license_declared"],"files":[]}
        out.append(("\n=== "+name+" "+version+" | "+p["license_declared"]+" ===\n").encode())
        for f,raw in files:
            sha=hashlib.sha256(raw).hexdigest()
            out.extend([("\n--- "+f+" | SHA-256 "+sha+" | "+str(len(raw))+" bytes ---\n").encode(),raw,b"\n--- end upstream text ---\n"])
            row["files"].append({"path":f,"bytes":len(raw),"sha256":sha})
        entries.append(row)
    bundle=b"".join(out)
    require(len(bundle)<=4*1024*1024,"notice bundle size limit")
    index={"schema":1,"cargo_lock_sha256":inv["cargo_lock_sha256"],"bundle_sha256":hashlib.sha256(bundle).hexdigest(),"packages":entries,"legal_compliance_qualified":False}
    return bundle,evidence.encoded(index).encode()
def main():
    p=argparse.ArgumentParser();p.add_argument("mode",choices=("bundle","index","check"));args=p.parse_args()
    bundle,index=generate()
    if args.mode=="check":
        require((ROOT/"release/THIRD-PARTY-NOTICES.txt").read_bytes()==bundle,"stale notices")
        require((ROOT/"release/license-inventory.json").read_bytes()==index,"stale license inventory")
        print("Verified",len(FILES),"locked package notice collections")
    else:sys.stdout.buffer.write(bundle if args.mode=="bundle" else index)
if __name__=="__main__":
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as exc:raise SystemExit("License evidence unavailable: "+str(exc))
