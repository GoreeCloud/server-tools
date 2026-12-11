#!/usr/bin/env python3
"""Verify pinned detached build evidence; never sign or authorize a release."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import compare_build_manifests as manifests
import reproducible_build as builds

NAMESPACE = "goreecloud-server-tools-build-evidence-v1"
PRINCIPAL = "gc-server-tools-build-review"
require = manifests.require


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _public_key(raw):
    # Exactly one bare software Ed25519 key; no options or extra principals.
    require(re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/]{68}\n", raw) is not None,
            "expected canonical bare Ed25519 public key")
    blob = base64.b64decode(raw.split()[1], validate=True)
    require(blob[:19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
            and len(blob) == 51, "invalid Ed25519 key encoding")
    return raw


def _verify_signature(raw, sig, key):
    # OpenSSH is the cryptographic authority. Refuse ambiguous transport
    # encodings before invoking it; do not interpret signature internals.
    lines = sig.split(b"\n")
    require(len(lines) >= 4 and lines[0] == b"-----BEGIN SSH SIGNATURE-----"
            and lines[-2:] == [b"-----END SSH SIGNATURE-----", b""]
            and all(re.fullmatch(rb"[A-Za-z0-9+/=]+", line) for line in lines[1:-2]),
            "invalid SSHSIG armor")
    encoded = b"".join(lines[1:-2])
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise ValueError("invalid SSHSIG encoding") from None
    require(decoded.startswith(b"SSHSIG") and base64.b64encode(decoded) == encoded,
            "noncanonical SSHSIG encoding")
    # Verify the exact signed bytes rather than reconstructed JSON.
    with tempfile.TemporaryDirectory(prefix="gc-build-signature-") as tmp:
        root = Path(tmp)
        for name, payload in (("allowed", PRINCIPAL.encode()+b" namespaces=\""
                               +NAMESPACE.encode()+b"\" "+key), ("signature", sig)):
            fd = os.open(root/name, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(payload)
        result = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(root/"allowed"),
             "-I", PRINCIPAL, "-n", NAMESPACE, "-s", str(root/"signature")],
            input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, env={"PATH":"/usr/bin:/bin", "HOME":tmp, "LC_ALL":"C"})
        require(result.returncode == 0, "signature refused")

def verify(manifest, signature, public_key, manifest_pin, key_pin, binary_dir):
    for pin in (manifest_pin, key_pin):
        require(isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin),
                "invalid independently retained digest")
    raw = manifests.read_bytes(manifest)
    key = _public_key(manifests.read_bytes(public_key, 128))
    sig = manifests.read_bytes(signature, 16384)
    require(hmac.compare_digest(_sha(raw), manifest_pin)
            and hmac.compare_digest(_sha(key), key_pin), "independent digest mismatch")
    data = manifests.decode(raw)
    _verify_signature(raw, sig, key)
    root = Path(binary_dir)
    require(root.is_dir() and root.resolve() == root.absolute(), "unsafe binary directory")
    require(builds.binary_manifest(root, data["target"]) == data["binary_manifests"],
            "binary evidence mismatch")
    # Repeat input observations; no claim of atomic multi-file snapshot.
    require(manifests.read_bytes(manifest) == raw
            and manifests.read_bytes(public_key, 128) == key
            and manifests.read_bytes(signature, 16384) == sig,
            "signature inputs changed")
    return {"schema":1, "status":"pinned_signed_build_evidence_matched",
            "manifest_sha256":manifest_pin, "public_key_sha256":key_pin,
            "source_commit":data["source_commit"], "target":data["target"],
            "signature_verified":True, "binary_evidence_matched":True,
            "builder_identity_authenticated":False, "independent_host_verified":False,
            "freshness_verified":False, "candidate_qualified":False,
            "release_authorized":False, "production_authorized":False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "signature", "public_key", "manifest_pin", "key_pin", "binary_dir"):
        parser.add_argument(name)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(**vars(args)), indent=2, sort_keys=True))
    except (ValueError, OSError, TypeError, subprocess.SubprocessError):
        raise SystemExit("Signed build evidence refused") from None
