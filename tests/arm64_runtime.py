"""Native ARM64 target and runtime sanity checks on an authorized CI runner."""
import json
import os
import pathlib
import subprocess
import sys

assert os.uname().sysname == "Linux" and os.uname().machine == "aarch64"
assert len(sys.argv) == 3
for arg, expected in zip(sys.argv[1:], ("gc-server", "gc-serverd")):
    binary = pathlib.Path(arg).resolve(strict=True)
    assert binary.name == expected and binary.is_file()
    with binary.open("rb") as f:
        header = f.read(64)
    assert len(header) == 64
    assert header[:6] == b"\x7fELF\x02\x01"
    assert int.from_bytes(header[18:20], "little") == 183  # EM_AARCH64
    command = "--version" if expected == "gc-server" else "contract"
    result = subprocess.run([str(binary), command], capture_output=True, text=True, timeout=5)
    assert result.returncode == 0
    if expected == "gc-server":
        assert "0.1.0-alpha.1" in result.stdout
    else:
        assert json.loads(result.stdout)["schema"] == 1
print(json.dumps({"schema":1,"target":"aarch64-unknown-linux-gnu","host_architecture_observed":"aarch64","elf_machine_verified":True,"binaries_executed":2,"scope":"native_hosted_debug_runtime","signed_provenance":False,"candidate_qualified":False}))
