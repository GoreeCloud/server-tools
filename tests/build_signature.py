"""Disposable software signer and synthetic ELF headers; never execute binaries."""
import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
import verify_build_signature as v
import reproducible_build as b

def reject(fn):
    try:
        fn()
    except (ValueError, OSError, subprocess.SubprocessError):
        return
    raise AssertionError("expected refusal")

with tempfile.TemporaryDirectory(prefix="gc-build-signer-fixture-") as tmp:
    root = pathlib.Path(tmp)
    keys = root/"signer"
    subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(keys)],
                   check=True,timeout=10,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    key = root/"bare.pub"
    key.write_bytes(b" ".join(keys.with_suffix(".pub").read_bytes().split()[:2])+b"\n")
    manifest = root/"manifest.json"
    binaries = root/"binaries"
    binaries.mkdir()
    for target,(_,machine) in b.TARGETS.items():
        for name in b.BINARIES:
            raw=bytearray(64)
            raw[:7]=b"\x7fELF\x02\x01\x01"
            raw[16:18]=b"\x03\x00"
            raw[18:20]=machine.to_bytes(2,"little")
            raw[20:24]=b"\x01\x00\x00\x00"
            raw[52:54]=b"\x40\x00"
            (binaries/name).write_bytes(raw)
        data={"schema":1,"source_commit":"a"*40,"cargo_lock_sha256":"b"*64,
              "target":target,"rustc":"rustc 1.85.0 fixture","cargo":"cargo 1.85.0 fixture",
              "source_date_epoch":1,"scope":"same_host_two_clean_builds_distinct_source_and_target_paths",
              "binary_manifests":b.binary_manifest(binaries,target),"byte_identity_verified":True,
              "independent_host_verified":False,"signed_provenance":False,"candidate_qualified":False}
        original=json.dumps(data).encode()
        manifest.write_bytes(original)
        sig=root/"manifest.json.sig"
        def sign(namespace):
            if sig.exists():sig.unlink()
            subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(keys),"-n",namespace,str(manifest)],
                           check=True,timeout=10,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        sign(v.NAMESPACE)
        pin=hashlib.sha256(original).hexdigest()
        kp=hashlib.sha256(key.read_bytes()).hexdigest()
        def check(mp=pin,k=kp):return v.verify(manifest,sig,key,mp,k,binaries)
        r=check()
        assert r["signature_verified"] and r["binary_evidence_matched"] and not r["release_authorized"]
        reject(lambda:check("0"*64));reject(lambda:check(pin,"0"*64))
        manifest.write_bytes(original+b" ")
        reject(check)
        reject(lambda:check(hashlib.sha256(manifest.read_bytes()).hexdigest()))
        manifest.write_bytes(original)
        bad=binaries/"gc-server";old=bad.read_bytes();bad.write_bytes(old+b"x")
        reject(check);bad.write_bytes(old)
        sign("wrong-build-namespace");reject(check)
        sign(v.NAMESPACE)
        original_key=key.read_bytes();key.write_bytes(original_key+original_key)
        reject(lambda:check(pin,hashlib.sha256(key.read_bytes()).hexdigest()))
        key.write_bytes(original_key)
        assert check()["signature_verified"]
print("Pinned signed evidence: AMD64/ARM64 fixtures, tampered manifest/binary, wrong pins, namespace and key shape refused")
