#!/usr/bin/env python3
"""Deterministic source dependency evidence; not a vulnerability or binary scan."""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import tarfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-gnu"
ARM_TARGET = "aarch64-unknown-linux-gnu"
TARGETS = {TARGET: "x86_64", ARM_TARGET: "aarch64"}
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
MAX_BYTES = 64 * 1024 * 1024
MAX_FILES = 20000

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def command(*args):
    return subprocess.check_output(args, cwd=ROOT, timeout=90, text=True)

def verify_archive(archive, source, name, checksum):
    require(archive.is_file() and not archive.is_symlink(), "missing or unsafe archive: "+name)
    require(archive.stat().st_size <= MAX_BYTES, "archive size limit: "+name)
    require(sha(archive.read_bytes()) == checksum, "archive digest mismatch: "+name)
    require(source.is_dir() and not source.is_symlink(), "unsafe extracted source: "+name)
    files = set()
    size = 0
    count = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            count += 1
            require(count <= MAX_FILES, "archive entry cap: "+name)
            path = pathlib.PurePosixPath(member.name)
            require(not path.is_absolute() and path.parts and path.parts[0] == name and ".." not in path.parts, "unsafe archive path: "+name)
            require(member.isfile() or member.isdir(), "unsupported archive entry: "+name)
            if member.isdir():
                continue
            rel = pathlib.PurePosixPath(*path.parts[1:])
            require(rel.parts and str(rel) not in files, "duplicate archive file: "+name)
            size += member.size
            require(size <= MAX_BYTES, "extracted size limit: "+name)
            files.add(str(rel))
            dest = source.joinpath(*rel.parts)
            require(dest.is_file() and not any(source.joinpath(*rel.parts[:i]).is_symlink() for i in range(1,len(rel.parts)+1)), "unsafe extracted path: "+name)
            require(dest.stat().st_size == member.size and dest.read_bytes() == tar.extractfile(member).read(), "extracted file mismatch: "+name)
    actual = set()
    for path in source.rglob("*"):
        require(not path.is_symlink(), "unexpected source symlink: "+name)
        if path.is_file():
            actual.add(path.relative_to(source).as_posix())
            require(len(actual)<=MAX_FILES+2,"source file cap: "+name)
        else:
            require(path.is_dir(),"unexpected source entry: "+name)
    require(files <= actual and actual-files <= {".cargo-ok",".cargo-checksum.json"}, "unexpected extracted files: "+name)
    return len(files)

def parse_tree(tree,packages):
    active=set()
    for line in tree.splitlines():
        if not line:
            continue
        match=re.fullmatch(r"([A-Za-z0-9_-]+) v([^ ]+)(?: \([^\r\n]*\))?(?: \(\*\))?",line)
        require(match is not None,"unexpected cargo tree output")
        key=match.groups()
        require(key in packages,"unexpected tree package")
        active.add(key)
    require(active,"empty cargo tree")
    return active

def generate():
    raw=(ROOT/"Cargo.lock").read_bytes()
    lock=tomllib.loads(raw.decode())
    require(lock["version"]==4,"unsupported lock format")
    rows=lock["package"]
    require(0<len(rows)<=256,"lock package cap")
    by_name={p["name"]:p for p in rows}
    require(len(by_name)==len(rows),"ambiguous package name; review new graph")
    meta=json.loads(command("cargo","metadata","--offline","--locked","--format-version","1"))
    packages={(p["name"],p["version"]):p for p in meta["packages"]}
    require(set(packages)=={(p["name"],p["version"]) for p in rows},"lock/metadata mismatch")
    trees={}
    for target,arch in TARGETS.items():
        for scope,edges in (("tree","normal,build,dev"),("release_tree","normal,build")):
            trees[f"in_linux_{arch}_{scope}"]=parse_tree(command("cargo","+1.85.0","tree","--offline","--locked","--target",target,"--prefix","none","--format","{p}","--edges",edges),packages)
        require(trees[f"in_linux_{arch}_release_tree"] <= trees[f"in_linux_{arch}_tree"],"release tree not subset of development tree")
    inventory=[]
    for row in sorted(rows,key=lambda r:r["name"]):
        name,version=row["name"],row["version"]
        require(re.fullmatch(r"[A-Za-z0-9_-]+",name) and re.fullmatch(r"[0-9A-Za-z.+-]+",version),"invalid package identity")
        p=packages[(name,version)]
        local="source" not in row
        license=p.get("license")
        require(license in {"MIT","Apache-2.0","MIT OR Apache-2.0","MIT/Apache-2.0","Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"},"unreviewed license declaration: "+name)
        # Normalize the deprecated slash expression; retain original declaration separately.
        normalized="MIT OR Apache-2.0" if license=="MIT/Apache-2.0" else license
        entry={"name":name,"version":version,"purl":f"pkg:cargo/{name}@{version}","workspace":local,"license_declared":license,"license_expression":normalized,"locked_dependencies":sorted(row.get("dependencies",[]))}
        entry.update({key:(name,version) in active for key,active in trees.items()})
        require(all(d in by_name for d in entry["locked_dependencies"]),"ambiguous dependency edge")
        if local:
            require(name in {"gc-server","gc-server-core"} and p["source"] is None,"unreviewed workspace package")
        else:
            require(row["source"]==p["source"]==REGISTRY and re.fullmatch(r"[0-9a-f]{64}",row["checksum"]),"unexpected registry or checksum")
            source=pathlib.Path(p["manifest_path"]).parent
            archive=source.parents[2]/"cache"/source.parent.name/(source.name+".crate")
            require(source.name==f"{name}-{version}","unexpected source layout")
            entry["archive_sha256"]=row["checksum"]
            entry["verified_source_files"]=verify_archive(archive,source,source.name,row["checksum"])
        inventory.append(entry)
    for key,active in trees.items():
        require(len(active)==sum(p[key] for p in inventory),"tree membership mismatch")
        require(all(p[key] for p in inventory if p["workspace"]),"workspace missing from tree")
    return {"schema":2,"scope":"all_locked_cargo_packages_and_dual_linux_target_dependency_trees","targets":list(TARGETS),"tree_edges":{"tree":"normal,build,dev","release_tree":"normal,build"},"cargo_lock_sha256":sha(raw),"packages":inventory,"vulnerability_scan_performed":False,"binary_composition_verified":False,"license_compliance_qualified":False,"provenance_authenticated":False,"candidate_qualified":False}

def sbom(inv):
    def component(p):
        c={"type":"application" if p["name"]=="gc-server" else "library","bom-ref":p["purl"],"name":p["name"],"version":p["version"],"purl":p["purl"],"licenses":[{"expression":p["license_expression"]}],"properties":[{"name":f"goreecloud:linux-{arch}-{scope.replace('_','-')}","value":str(p[f"in_linux_{arch}_{scope}"]).lower()} for arch in TARGETS.values() for scope in ("tree","release_tree")]}
        if not p["workspace"]:
            c["hashes"]=[{"alg":"SHA-256","content":p["archive_sha256"]}]
            c["properties"].append({"name":"goreecloud:hash-scope","value":"crates.io source archive"})
        return c
    by_name={p["name"]:p for p in inv["packages"]}
    return {"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":component(by_name["gc-server"]),"properties":[{"name":"goreecloud:scope","value":inv["scope"]},{"name":"goreecloud:cargo-lock-sha256","value":inv["cargo_lock_sha256"]},{"name":"goreecloud:binary-composition-verified","value":"false"},{"name":"goreecloud:vulnerability-scan-performed","value":"false"}]},"components":[component(p) for p in inv["packages"] if p["name"]!="gc-server"],"dependencies":[{"ref":p["purl"],"dependsOn":[by_name[d]["purl"] for d in p["locked_dependencies"]]} for p in inv["packages"]]}

def encoded(data):
    return json.dumps(data,indent=2,sort_keys=True,ensure_ascii=True)+"\n"

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["inventory","sbom","check"])
    args=parser.parse_args()
    inv=generate()
    bom=sbom(inv)
    if args.mode=="check":
        for name,data in [("dependency-inventory.json",inv),("sbom.cdx.json",bom)]:
            require((ROOT/"release"/name).read_text()==encoded(data),"stale release evidence: "+name)
        print("Verified all locked archives and extracted files; committed evidence matches")
    else:
        print(encoded(inv if args.mode=="inventory" else bom),end="")

if __name__=="__main__":
    try:
        main()
    except (ValueError,OSError,subprocess.SubprocessError,tarfile.TarError) as exc:
        raise SystemExit("Release evidence unavailable: "+str(exc))
