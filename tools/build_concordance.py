#!/usr/bin/env python3
"""Verify two distinct pinned keys over one build manifest and binary set."""
import argparse
import hmac
import json
from pathlib import Path
import re
import subprocess

import verify_build_signature as signatures

manifests = signatures.manifests
builds = signatures.builds
require = signatures.require


def verify(manifest, manifest_pin, first_signature, first_key, first_key_pin,
           second_signature, second_key, second_key_pin, binary_dir):
    # Pin values are trusted independently by the caller. Distinct public
    # keys are not evidence of distinct people, hosts, or custody domains.
    for pin in (manifest_pin, first_key_pin, second_key_pin):
        require(isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin),
                "invalid independently retained digest")
    require(not hmac.compare_digest(first_key_pin, second_key_pin),
            "distinct pinned keys required")
    raw = manifests.read_bytes(manifest)
    require(hmac.compare_digest(signatures._sha(raw), manifest_pin),
            "manifest digest mismatch")
    data = manifests.decode(raw)
    reviewed = []
    for signature_path, key_path, key_pin in (
            (first_signature, first_key, first_key_pin),
            (second_signature, second_key, second_key_pin)):
        key = signatures._public_key(manifests.read_bytes(key_path, 128))
        sig = manifests.read_bytes(signature_path, 16384)
        require(hmac.compare_digest(signatures._sha(key), key_pin),
                "key digest mismatch")
        reviewed.append((signature_path, key_path, key_pin, sig, key))
    require(reviewed[0][4] != reviewed[1][4] and reviewed[0][3] != reviewed[1][3],
            "distinct signature and key evidence required")
    for _, _, _, sig, key in reviewed:
        signatures._verify_signature(raw, sig, key)
    root = Path(binary_dir)
    require(root.is_absolute() and root.is_dir() and root.resolve() == root,
            "unsafe binary directory")
    require(builds.binary_manifest(root, data["target"]) == data["binary_manifests"],
            "binary evidence mismatch")
    for sig_path, key_path, _, sig, key in reviewed:
        require(manifests.read_bytes(sig_path, 16384) == sig
                and manifests.read_bytes(key_path, 128) == key,
                "signature inputs changed")
    require(manifests.read_bytes(manifest) == raw, "manifest changed")
    require(root.resolve() == root
            and builds.binary_manifest(root, data["target"]) == data["binary_manifests"],
            "binary evidence changed")
    return {
        "schema": 1, "kind": "goreecloud-build-concordance",
        "status": "distinct_pinned_keys_matched", "manifest_sha256": manifest_pin,
        "source_commit": data["source_commit"], "target": data["target"],
        "verified_key_sha256": sorted((first_key_pin, second_key_pin)),
        "signature_count": 2, "distinct_keys_verified": True,
        "binary_evidence_matched": True,
        "independent_signers_authenticated": False,
        "independent_custody_verified": False,
        "builder_identity_authenticated": False,
        "independent_host_verified": False,
        "freshness_verified": False, "atomic_snapshot": False,
        "candidate_qualified": False, "release_authorized": False,
        "production_authorized": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "manifest_pin", "first_signature", "first_key",
                 "first_key_pin", "second_signature", "second_key", "second_key_pin",
                 "binary_dir"):
        parser.add_argument(name)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(**vars(args)), indent=2, sort_keys=True))
    except (ValueError, OSError, TypeError, subprocess.SubprocessError):
        raise SystemExit("Build concordance refused") from None
