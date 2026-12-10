import json,os,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
root=pathlib.Path("/sys/fs/cgroup/system.slice")
def snap():
 try:
  rows={}
  for p in root.iterdir():
   if p.name.endswith(".service"):
    m=p.stat()
    v=dict(l.split() for l in (p/"cgroup.events").read_text().splitlines())
    rows[p.name]=(m.st_dev,m.st_ino,int(v["populated"]),int(v["frozen"]))
  return rows
 except (OSError,ValueError,KeyError):return None
a=snap()
r=subprocess.run([binary,"service","cgroups"],capture_output=True,text=True,timeout=10,env={"PATH":"/nonexistent","LC_ALL":"C"})
b=snap()
d=json.loads(r.stdout)
if r.returncode==0:
 assert d["scope"]=="visible_direct_system_slice_service_named_cgroups"
 assert d["cgroups"]==d["populated"]+d["empty"] and 0<=d["populated_and_frozen"]<=min(d["populated"],d["frozen"])
 assert d["frozen"]<=d["cgroups"] and d["membership_rechecked"] and not d["atomic_snapshot"]
 assert not d["identity_included"] and not d["external_command_used"] and not d["systemd_unit_state_assessed"]
 if a and a==b:
  expected=[len(a),sum(x[2] for x in a.values()),sum(x[3] for x in a.values()),sum(x[2]*x[3] for x in a.values())]
  assert [d[k] for k in ["cgroups","populated","frozen","populated_and_frozen"]]==expected
  print("ServiceFlow direct cgroup stable enclosing sample parity:",expected)
 else:print("ServiceFlow live scoped report; enclosing sample changed")
else:
 assert r.returncode==1 and d["error"]=="service_cgroups_unavailable"
 print("ServiceFlow unavailable scope refusal verified")
assert subprocess.run([binary,"service","cgroups","/tmp"],capture_output=True,timeout=5).returncode==2
