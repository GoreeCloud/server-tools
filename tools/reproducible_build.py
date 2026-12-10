#!/usr/bin/env python3
"""Same-host, two-clean-build reproducibility check; no publication."""
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
TARGET="x86_64-unknown-linux-gnu"
BINARIES=("gc-server","gc-serverd")
PATHS=("Cargo.toml","Cargo.lock","crates","apps")

def require(ok,msg):
    if not ok:
        raise ValueError(msg)

def command(*args,cwd=ROOT,env=None,timeout=120):
    return subprocess.check_output(args,cwd=cwd,env=env,timeout=timeout)

def snapshot(archive,dest):
    seen=set()
    total=0
    with tarfile.open(fileobj=io.BytesIO(archive),mode="r:") as tar:
        for i,m in enumerate(tar):
            require(i<10000,"source entry cap")
            p=pathlib.PurePosixPath(m.name)
            require(p.parts and not p.is_absolute() and ".." not in p.parts and p.parts[0] in PATHS,"unsafe source path")
            require(m.isfile() or m.isdir(),"unsupported source entry")
            require(str(p) not in seen,"duplicate source entry")
            seen.add(str(p))
            f=dest.joinpath(*p.parts)
            if m.isdir():
                f.mkdir(parents=True,exist_ok=True)
            else:
                total+=m.size
                require(total<=32*1024*1024,"source size cap")
                f.parent.mkdir(parents=True,exist_ok=True)
                with f.open("xb") as out:
                    out.write(tar.extractfile(m).read())

def binary_manifest(root):
    result={}
    for name in BINARIES:
        p=root/name
        require(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=64*1024*1024,"missing or unsafe binary")
        data=p.read_bytes()
        require(data.startswith(b"\x7fELF") and data[4:6]==b"\x02\x01" and data[18:20]==b"\x3e\x00","unexpected ELF target")
        result[name]={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    return result

def compare(a,b):
    require(a==b,"release binary mismatch")
    return a

def run():
    require(os.uname().sysname=="Linux" and os.uname().machine=="x86_64","unsupported build host")
    subprocess.run(["python3","-B",str(ROOT/"tools/release_evidence.py"),"check"],cwd=ROOT,check=True,timeout=120,stdout=sys.stderr)
    rev=command("git","rev-parse","HEAD").decode().strip()
    require(not command("git","status","--porcelain","--untracked-files=all","--",*PATHS).strip(),"build source differs from HEAD")
    epoch=command("git","show","-s","--format=%ct",rev).decode().strip()
    archive=command("git","archive",rev,"--",*PATHS)
    require(len(archive)<=32*1024*1024,"archive size cap")
    # Preserve only toolchain lookup and Cargo cache paths; no inherited compiler flags.
    home=pathlib.Path.home()
    base={"PATH":os.environ["PATH"],"HOME":str(home),"CARGO_HOME":os.environ.get("CARGO_HOME",str(home/".cargo")),"RUSTUP_HOME":os.environ.get("RUSTUP_HOME",str(home/".rustup")),"LC_ALL":"C","TZ":"UTC","SOURCE_DATE_EPOCH":epoch,"CARGO_INCREMENTAL":"0","CARGO_BUILD_JOBS":"2","CARGO_NET_OFFLINE":"true"}
    rustc=command("rustc","+1.85.0","--version",env=base).decode().strip()
    cargo=command("cargo","+1.85.0","--version",env=base).decode().strip()
    require(rustc.startswith("rustc 1.85.0 ") and cargo.startswith("cargo 1.85.0 "),"toolchain mismatch")
    with tempfile.TemporaryDirectory(prefix="gc-build-evidence-") as tmp:
        results=[]
        for label in ("first","second-longer-path"):
            dest=pathlib.Path(tmp)/label
            dest.mkdir()
            snapshot(archive,dest)
            target=dest/"target"
            env=base|{"CARGO_TARGET_DIR":str(target),"CARGO_ENCODED_RUSTFLAGS":"\x1f".join(["--remap-path-prefix="+str(dest)+"=/goreecloud/source","--remap-path-prefix="+base["CARGO_HOME"]+"=/goreecloud/cargo"])}
            subprocess.run(["cargo","+1.85.0","build","--release","--workspace","--bins","--target",TARGET,"--offline","--locked"],cwd=dest,env=env,check=True,timeout=240)
            results.append(binary_manifest(target/TARGET/"release"))
        binaries=compare(*results)
    return {"schema":1,"source_commit":rev,"cargo_lock_sha256":hashlib.sha256((ROOT/"Cargo.lock").read_bytes()).hexdigest(),"target":TARGET,"rustc":rustc,"cargo":cargo,"source_date_epoch":int(epoch),"scope":"same_host_two_clean_builds_distinct_source_and_target_paths","binary_manifests":binaries,"byte_identity_verified":True,"independent_host_verified":False,"signed_provenance":False,"candidate_qualified":False}

if __name__=="__main__":
    try:
        print(json.dumps(run(),indent=2,sort_keys=True))
    except (ValueError,OSError,subprocess.SubprocessError,tarfile.TarError) as exc:
        raise SystemExit("Build evidence unavailable: "+str(exc))
