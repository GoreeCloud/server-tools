"""Exercise real binary and parse its JSON; no network or mutation."""
import json
import subprocess
import sys

binary = sys.argv[1]
def run(*args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=5)
for args in [("status",), ("doctor",), ("host", "snapshot"), ("capability", "list")]:
    result = run(*args)
    assert result.returncode == 0, (args, result.stderr)
    data = json.loads(result.stdout)
    assert data["schema"] == 1
    if args == ("host", "snapshot"):
        assert 0 <= data["memory_available_kib"] <= data["memory_total_kib"]
        assert data["available_parallelism"] >= 1
        assert data["identity_included"] is False
    if args == ("capability", "list"):
        assert len(data["capabilities"]) == 4
        assert all(c["mesh"] == "not_qualified" and c["risk"] == "read_only" for c in data["capabilities"])
assert run("--version").returncode == 0
assert run("--help").returncode == 0
bad = run("service", "restart", "synthetic-secret-marker")
assert bad.returncode == 2 and not bad.stdout and "synthetic-secret-marker" not in bad.stderr
assert run("status", "--remote").returncode == 2
print("8 real CLI smoke scenarios passed")
