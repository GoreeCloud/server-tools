import json,pathlib,subprocess,sys,collections,os
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a):
 return subprocess.run([binary,*a],capture_output=True,text=True,timeout=10)
r=run("container","inspect");d=json.loads(r.stdout)
if r.returncode==0:
 assert d["scope"]=="current_process_visible_cgroup_v2"
 assert 0<=d["metrics_observed"]<=5 and not d["container_identity_verified"] and not d["effective_ancestor_limits_assessed"]
 for k in ["memory_max","pids_max"]:assert d[k]["kind"] in {"finite","unlimited_at_current_level","unknown"}
 for k in ["memory_current_bytes","pids_current","cpu_usage_usec_cumulative"]:assert d[k] is None or d[k]>=0
else:assert r.returncode==1 and d["error"]=="cgroup_unavailable"
r=run("update","inspect");d=json.loads(r.stdout)
if r.returncode==0:
 assert d["records"]==sum(d[k] for k in ["installed","residual_config","not_installed","transitional"])
 assert not d["update_candidates_assessed"] and not d["packages_modified"] and not d["execution_authorized"]
 q=subprocess.run(["/usr/bin/dpkg-query","-W","-f=${db:Status-Abbrev}\\n"],capture_output=True,text=True,timeout=5,env={"LC_ALL":"C","PATH":"/usr/bin:/bin"})
 assert q.returncode==0
 lines=q.stdout.splitlines()
 assert all(len(l)==3 for l in lines)
 assert d["records"]==len(lines)
 assert d["installed"]==sum(l[1]=="i" for l in lines)
else:assert r.returncode==1 and d["error"]=="package_state_unavailable"
assert run("container","inspect","arbitrary-path").returncode==2
assert run("update","apply").returncode==2
print("ContainerOps bounded current-cgroup view and UpdateFlow offline package state tests passed")
