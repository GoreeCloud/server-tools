"""Exercise real binary and parse its JSON; no network or mutation."""
import json
import subprocess
import sys

binary = sys.argv[1]
def run(*args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=5)
for args in [("status",), ("doctor",), ("host", "snapshot"), ("capability", "list"), ("health", "check"), ("network", "inspect")]:
    result = run(*args)
    assert result.returncode == 0, (args, result.stderr)
    data = json.loads(result.stdout)
    assert data["schema"] == 1
    if args == ("host", "snapshot"):
        assert 0 <= data["memory_available_kib"] <= data["memory_total_kib"]
        assert data["available_parallelism"] >= 1
        assert data["identity_included"] is False
    if args == ("health", "check"):
        assert 0 <= data["memory_available_bp"] <= 10000
        assert data["state"] in {"normal", "warning", "critical", "unknown"}
        assert data["remediation_performed"] is False
    if args == ("network", "inspect"):
        assert data["interfaces_excluding_loopback"] >= 0
        assert data["counter_kind"] == "cumulative_interface_sum"
        assert data["identity_included"] is False
    if args == ("capability", "list"):
        assert len(data["capabilities"]) == 8
        assert all(c["mesh"] == "not_qualified" and c["risk"] == "read_only" for c in data["capabilities"])
assert run("--version").returncode == 0
assert run("--help").returncode == 0
bad = run("service", "restart", "synthetic-secret-marker")
assert bad.returncode == 2 and not bad.stdout and "synthetic-secret-marker" not in bad.stderr
assert run("status", "--remote").returncode == 2
storage = run("storage", "inspect")
assert storage.returncode == 0, storage.stderr
s = json.loads(storage.stdout)
assert s["scope"] == "root_filesystem"
assert 0 <= s["use_percent"] <= 100
assert s["used_bytes"] + s["available_bytes"] <= s["total_bytes"]
assert s["remediation_performed"] is False
services = run("service", "inspect")
d = json.loads(services.stdout)
if services.returncode == 0:
    assert d["total"] == sum(d[k] for k in ["active","inactive","failed","transitioning","other"])
    assert d["identity_included"] is False
else:
    assert services.returncode == 1 and d == {"schema":1,"error":"service_unavailable"}
    assert not services.stderr
    print("system manager unavailable: fail-closed path verified")
print("12 CLI smoke scenarios passed")
