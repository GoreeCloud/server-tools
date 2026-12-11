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
active=observed=nominal=elevated=worst=0
labels=("normal","warning","critical")
def severity(bp):return 2 if bp>=2000 else 1 if bp>=500 else 0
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
    rolling=severity(row["some"]["avg10_bp"])
    interval=row["some"]["interval_bp_estimate"]
    valid=row["some"]["stall_us_delta"]<=us
    short=severity(interval) if valid else 0
    level=max(rolling,short)
    pattern=("both_windows_elevated" if rolling and short else "rolling_window_elevated" if rolling else "short_interval_elevated" if short else "neither_window_elevated") if valid else "interval_outside_nominal_range"
    assert row["advisory"]=={"state":labels[level] if level or valid else "unknown","pattern":pattern,"interval_within_nominal_range":valid}
    values=[row["some"][f"avg{n}_bp"] for n in (10,60,300)]
    levels=[severity(v) for v in values]
    elevated_windows=[str(n)+"s" for n,level in zip((10,60,300),levels) if level]
    pattern=("none_elevated" if not elevated_windows else "all_elevated" if len(elevated_windows)==3 else "_".join(elevated_windows)+("_only" if len(elevated_windows)==1 else "")+"_elevated")
    assert row["rolling_profile"]=={"policy":"resourceiq-rolling-preview-v1","avg10_state":labels[levels[0]],"avg60_state":labels[levels[1]],"avg300_state":labels[levels[2]],"worst_window_state":labels[max(levels)],"elevated_windows":len(elevated_windows),"pattern":pattern,"avg10_minus_avg60_bp":values[0]-values[1],"avg60_minus_avg300_bp":values[1]-values[2],"trend_verified":False,"independent_windows":False}
    nominal+=valid
    elevated+=level>0
    worst=max(worst,level)
    active+=row["some"]["stall_us_delta"]>0
    if row["full"] is not None:assert row["full"]["stall_us_delta"]<=row["some"]["stall_us_delta"]
assert observed==d["sources_observed"] and observed>0
assert d["coverage"]==("complete_sources" if observed==3 else "partial")
assert active==d["sources_with_some_stall_delta"]
assert d["multiple_sources_with_stall_delta"]==(active>=2)
complete=observed==nominal==3
assert d["advisory"]=={"policy":"resourceiq-psi-preview-v1","state":labels[worst] if worst or complete else "unknown","complete":complete,"nominal_intervals":nominal,"elevated_sources":elevated,"root_cause_verified":False,"action_authorized":False}

for field in ("cpu_full_supported","simultaneous_stall_verified","causality_verified","cgroup_budget_assessed","identity_included","external_command_used","remediation_performed"):assert d[field] is False
assert subprocess.run([binary,"resource","pressure","/tmp"],capture_output=True,timeout=5).returncode==2
print("PSI native interval arithmetic, coverage, policy and enclosing counters passed")
