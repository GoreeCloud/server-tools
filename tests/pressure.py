import json,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
names=("cpu","memory","io")
def read():
    result={}
    for name in names:
        try:result[name]={l.split()[0]:int(l.split()[-1].split("=")[1]) for l in pathlib.Path("/proc/pressure",name).read_text().splitlines()}
        except (OSError,ValueError,IndexError):pass
    return result
before=read()
r=subprocess.run([binary,"resource","pressure"],capture_output=True,text=True,timeout=8,env={"PATH":"/nonexistent","LC_ALL":"C"})
after=read()
assert r.returncode==0,(r.returncode,r.stdout,r.stderr)
d=json.loads(r.stdout)
assert set(d["resources"])==set(names)
active=observed=0
for name,row in d["resources"].items():
    if row is None:continue
    observed+=1
    us=row["elapsed_us"]
    assert 500000<=us<=5000000
    assert (row["full"] is None)==(name=="cpu")
    for kind in ("some","full"):
        v=row[kind]
        if v is None:continue
        for avg in ("avg10_bp","avg60_bp","avg300_bp"):assert 0<=v[avg]<=10000
        bp=v["avg10_bp"]
        assert v["avg10_state"]==("critical" if bp>=2000 else "warning" if bp>=500 else "normal")
        assert v["interval_bp_estimate"]==v["stall_us_delta"]*10000//us
        if name in before and name in after and kind in before[name] and kind in after[name] and after[name][kind]>=before[name][kind]:
            assert v["stall_us_delta"]<=after[name][kind]-before[name][kind]
    active+=row["some"]["stall_us_delta"]>0
    if row["full"] is not None:assert row["full"]["stall_us_delta"]<=row["some"]["stall_us_delta"]
assert observed==d["sources_observed"] and observed>0
assert d["coverage"]==("complete_sources" if observed==3 else "partial")
assert active==d["sources_with_some_stall_delta"]
assert d["multiple_sources_with_stall_delta"]==(active>=2)
for field in ("cpu_full_supported","simultaneous_stall_verified","causality_verified","cgroup_budget_assessed","identity_included","external_command_used","remediation_performed"):assert d[field] is False
assert subprocess.run([binary,"resource","pressure","/tmp"],capture_output=True,timeout=5).returncode==2
print("PSI native interval arithmetic, coverage, policy and enclosing counters passed")
