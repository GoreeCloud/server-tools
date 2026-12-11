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
        assert len(data["capabilities"]) == 73
        assert sum(c["risk"] == "local_connectivity_probe" for c in data["capabilities"]) == 1
        assert sum(c["risk"] == "local_fleet_write" for c in data["capabilities"]) == 3
        assert sum(c["risk"] == "local_policy_write" for c in data["capabilities"]) == 5
        assert sum(c["risk"] == "local_history_write" for c in data["capabilities"]) == 3
        assert sum(c["risk"] == "local_queue_write" for c in data["capabilities"]) == 12
        assert all(c["mesh"] == "not_qualified" and c["risk"] in {"read_only","local_queue_write","local_history_write","local_policy_write","local_connectivity_probe","local_fleet_write"} for c in data["capabilities"])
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
logs = run("logs", "inspect")
j = json.loads(logs.stdout)
if logs.returncode == 0:
    assert j["sampled"] == sum(j["priority_counts"]) + j["unclassified"] <= 100
    assert j["messages_included"] is False and j["complete_journal_coverage"] is False
else:
    assert logs.returncode == 1 and j == {"schema":1,"error":"journal_unavailable"}
report = subprocess.run([binary, "diagnose"], capture_output=True, text=True, timeout=20)
assert report.returncode == 0
d = json.loads(report.stdout)
assert d["sources_expected"] == 5 and 0 <= d["sources_observed"] <= 5
assert d["remediation_performed"] is False and d["root_cause_established"] is False
import hashlib
for args in [("preflight","check"),("proof","capture")]:
    result = subprocess.run([binary,*args],capture_output=True,text=True,timeout=20)
    assert result.returncode == 0
    obj=json.loads(result.stdout)
    payload=obj["payload"] if args[0]=="proof" else obj
    assert payload["execution_authorized"] is False and payload["plan_bound"] is False
    assert payload["decision"] in {"blocked","review_required","insufficient_evidence"}
    if args[0]=="proof":
        raw=result.stdout.strip().split('"payload":',1)[1][:-1].encode()
        assert hashlib.sha256(raw).hexdigest()==obj["digest"]
        assert obj["signed"] is False and obj["persisted"] is False
plan=subprocess.run([binary,"repair","plan"],capture_output=True,text=True,timeout=20)
assert plan.returncode==0
obj=json.loads(plan.stdout)
raw=plan.stdout.strip().split('"payload":',1)[1][:-1].encode()
assert hashlib.sha256(raw).hexdigest()==obj["digest"]
assert obj["payload"]["execution_authorized"] is False
assert obj["payload"]["execution_supported"] is False
assert run("repair","execute").returncode==2
print("18 CLI smoke scenarios passed")
