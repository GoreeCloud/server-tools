"""Independent check of attention, service failures, service timers and host restart-check.

Expected values come from systemctl's own tables and the filesystem, not from the
binary. Read-only: no unit is started, stopped or changed.
"""
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import time

binary = str(pathlib.Path(sys.argv[1]).resolve())
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}"}


def call(*args, code=0, env=None):
    r = subprocess.run([binary, *args], capture_output=True, text=True, timeout=40, env=env)
    assert r.returncode == code, (args, r.returncode, r.stdout, r.stderr)
    assert not r.stderr or code == 2
    return json.loads(r.stdout) if code != 2 else None


def table(manager, *args):
    r = subprocess.run(["/usr/bin/systemctl", f"--{manager}", "--no-pager", "--output=json", *args],
                       capture_output=True, text=True, timeout=20, env=ENV)
    return json.loads(r.stdout or "[]") if r.returncode == 0 else None


def failures():
    """Compare names. Units can change between reads, so accept either side of the call."""
    before = {m: table(m, "list-units", "--all", "--state=failed") for m in ("system", "user")}
    r = subprocess.run([binary, "service", "failures"], capture_output=True, text=True, timeout=40)
    after = {m: table(m, "list-units", "--all", "--state=failed") for m in ("system", "user")}
    got = json.loads(r.stdout)
    if before == {"system": None, "user": None}:
        assert r.returncode == 1 and got == {"schema": 1, "error": "service_failures_unavailable"}
        print("no service manager: fail-closed path verified")
        return None
    assert r.returncode == 0 and got["identity_included"] is True and got["remediation_performed"] is False
    total = 0
    for row in got["managers"]:
        m = row["manager"]
        if row["status"] == "unavailable":
            assert before[m] is None or after[m] is None, m
            assert got["coverage"] == "partial"
            continue
        names = {u["unit"] for u in row["units"]}
        sides = [{u["unit"] for u in t} for t in (before[m], after[m]) if t is not None]
        assert row["units_omitted"] or names in sides or sides[0] != sides[-1], (names, sides)
        assert row["failed"] == len(names) + row["units_omitted"]
        for u in row["units"]:
            assert re.fullmatch(r"[a-z-]+", u["result"]) and u["result"] != "success"
            assert u["since_unix_seconds"] is None or 0 < u["since_unix_seconds"] <= time.time() + 1
        total += row["failed"]
    assert (got["state"] == "failed_units_present") == (total > 0)
    return total


def timers():
    r = subprocess.run([binary, "service", "timers"], capture_output=True, text=True, timeout=40)
    got = json.loads(r.stdout)
    if r.returncode:
        assert r.returncode == 1 and got == {"schema": 1, "error": "service_timers_unavailable"}
        return
    assert got["late_after_seconds"] == 300 and got["remediation_performed"] is False
    for row in got["managers"]:
        listed = table(row["manager"], "list-timers", "--all")
        if row["status"] == "unavailable" or listed is None:
            continue
        # A timer can be added or removed between the two reads, never dozens.
        assert abs(row["active"] + row["stopped"] - len(listed)) <= 2, (row, len(listed))
        flagged = {t["timer"]: t for t in row["timers"]}
        assert row["needs_attention"] == len(flagged) + row["timers_omitted"]
        for t in listed:
            ours = flagged.get(t["unit"])
            when = t.get("next") or 0
            if ours and "overdue" in ours["issues"] and when:
                assert ours["unit"] == t["activates"]
            # Clearly late by systemd's own table, with a margin for this test's runtime.
            if when and when / 1e6 < time.time() - 400:
                assert ours or row["timers_omitted"], t


def restart():
    got = call("host", "restart-check")
    release = os.uname().release
    assert got["running_kernel"] == release and got["restart_authorized"] is False

    def key(name):
        return [int(n) for n in re.findall(r"\d+", name)]

    def flavour(name):
        return re.sub(r"^[0-9.]+(\+[^-]*)?(-\d+(?=-|$))?-?", "", name)

    try:
        boot = [p.name[8:] for p in pathlib.Path("/boot").iterdir()
                if p.name.startswith("vmlinuz-") and stat.S_ISREG(p.lstat().st_mode)]
    except OSError:
        boot = []
    same = [k for k in boot if flavour(k) == flavour(release)]
    newer = any(key(k) > key(release) for k in same) if same else None
    flag = os.path.lexists("/run/reboot-required")
    assert got["newer_kernel_installed"] is newer, (got, same)
    assert got["running_kernel_installed"] is (release in boot)
    assert got["restart_flag_present"] is flag
    want = "restart_needed" if newer or flag else "unknown" if newer is None else "no_restart_needed"
    assert got["state"] == want, got
    kind = subprocess.run(["/usr/bin/findmnt", "-no", "FSTYPE", "-T", "/tmp"], capture_output=True, text=True).stdout.strip()
    assert got["temporary_folder_in_memory"] is (kind == "tmpfs"), (got, kind)
    assert (got["temporary_bytes_lost_on_restart"] is None) == (kind != "tmpfs")
    return want


def attention(failed, restart_state):
    got = call("attention")
    order = ["critical", "warning", "notice"]
    ranks = [order.index(f["severity"]) for f in got["findings"]]
    assert ranks == sorted(ranks) and got["healthy_claimed"] is False
    codes = {f["code"] for f in got["findings"]}
    assert len(codes) == len(got["findings"])
    assert ("restart_needed" in codes) == (restart_state == "restart_needed")
    assert ("restart" in got["not_checked"]) == (restart_state == "unknown")
    if failed:
        assert "services_failed" in codes
    if failed is None:
        assert "services" in got["not_checked"]
    s = os.statvfs("/")
    used = s.f_blocks - s.f_bfree
    percent = -(-100 * used // (used + s.f_bavail))
    if percent not in (79, 80):
        assert ("storage_low" in codes) == (percent >= 80)
    want = "attention_needed" if codes else "incomplete" if got["not_checked"] else "nothing_found"
    assert got["state"] == want
    for f in got["findings"]:
        # Every finding points at a real command that gives the detail.
        r = subprocess.run([binary, *f["details_command"].split()], capture_output=True, text=True, timeout=40)
        assert r.returncode == 0 and json.loads(r.stdout)["schema"] == 1


failed = failures()
timers()
attention(failed, restart())
# The caller's environment must not redirect the queries.
redirected = call("service", "failures", env={"XDG_RUNTIME_DIR": "/nonexistent", "PATH": "/nonexistent",
                                              "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent"}) if failed is not None else None
if redirected:
    assert {m["manager"]: m["status"] for m in redirected["managers"]} == {
        m["manager"]: m["status"] for m in call("service", "failures")["managers"]}
for bad in (("attention", "--fix"), ("service", "failures", "synthetic-secret-marker"), ("service", "timers", "x"),
            ("host", "restart"), ("host", "restart-check", "--now")):
    call(*bad, code=2)
print("attention, failures, timers and restart checks passed")
