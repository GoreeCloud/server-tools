import json,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
def sample():
    rows={}
    for line in pathlib.Path("/proc/diskstats").read_text().splitlines():
        a=line.split()
        rows[tuple(a[:3])]=list(map(int,a[3:]))
    return rows
before=sample()
p=subprocess.run([binary,"storage","performance"],capture_output=True,text=True,timeout=8,env={"PATH":"/nonexistent","LC_ALL":"C"})
after=sample()
assert p.returncode==0,(p.returncode,p.stdout,p.stderr)
d=json.loads(p.stdout)
ms=d["elapsed_ms"]
assert 500<=ms<=5000 and d["rows_observed"]>0
assert d["rows_reported"]==len(d["rows"])==min(8,d["active_rows"])
assert d["rows_omitted"]==d["active_rows"]-d["rows_reported"]
assert d["rows_observed"]>=d["active_rows"]
totals=[]
for r in d["rows"]:
    for k in ("read","write"):
        assert r[k+"_bytes_delta"]%512==0
        assert r[k+"_bytes_per_second_estimate"]==r[k+"_bytes_delta"]*1000//ms
        ops=r[k+"_operations_delta"]
        assert r[k+"_time_per_completion_us_estimate"]==(r[k+"_time_ms_delta"]*1000//ops if ops else None)
    assert r["busy_bp_estimate"]==r["io_busy_ms_delta"]*10000//ms
    assert r["mean_inflight_milli_estimate"]==r["weighted_io_ms_delta"]*1000//ms
    assert len(r)==15 and all(v is None or type(v) is int and v>=0 for v in r.values())
    totals.append(r["read_bytes_delta"]+r["write_bytes_delta"])
assert totals==sorted(totals,reverse=True)
if before.keys()==after.keys() and all(len(before[k])==len(after[k]) and all(y>=x for i,(x,y) in enumerate(zip(before[k],after[k])) if i!=8) for k in before):
    assert d["rows_observed"]==len(before)
    bounds=sorted(((after[k][2]-before[k][2]+after[k][6]-before[k][6])*512 for k in before),reverse=True)
    assert all(x<=y for x,y in zip(totals,bounds))
assert d["layered_devices_may_double_count"]
for k in ("physical_device_throughput_verified","physical_device_utilization_verified","device_identity_verified","identity_included","cross_sample_row_linkage_supported","atomic_snapshot","external_command_used","io_generated"):
    assert d[k] is False
assert subprocess.run([binary,"storage","performance","/tmp"],capture_output=True,timeout=5).returncode==2
print("Anonymous disk performance arithmetic, bounded ranks and enclosing counter checks passed")
