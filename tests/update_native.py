import json, pathlib, subprocess, sys, os, collections
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a):
 return subprocess.run([binary,*a],capture_output=True,text=True,timeout=15,env={"PATH":"/nonexistent","LC_ALL":"C"})
r=run("update","native")
d=json.loads(r.stdout)
assert r.returncode in (0,1)
if r.returncode==0:
 assert not d["external_command_used"] and not d["package_identity_included"] and not d["atomic_snapshot"]
 assert d["pending_updates_directory_empty_observed"]
 assert d["records"]==sum(d[k] for k in ("installed","residual_config","not_installed","transitional"))
 legacy=run("update","inspect")
 assert legacy.returncode==0
 old=json.loads(legacy.stdout)
 again=run("update","native")
 assert again.returncode==0
 repeat=json.loads(again.stdout)
 keys=["records","installed","residual_config","not_installed","transitional","reinstall_required","held_selections"]
 assert all(d[k]==old[k]==repeat[k] for k in keys),(d,old,repeat)
 q=subprocess.run(["/usr/bin/dpkg-query","-W","-f=${db:Status-Abbrev}\\n"],capture_output=True,text=True,timeout=10,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
 assert q.returncode==0
 lines=q.stdout.splitlines()
 c=collections.Counter(x[1] for x in lines)
 expected=[len(lines),c["i"],c["c"],c["n"],sum(v for k,v in c.items() if k not in "icn"),sum(x[2]=="R" for x in lines),sum(x[0]=="h" for x in lines)]
 assert [d[k] for k in keys]==expected
 print("Native UpdateFlow independent seven-counter parity:",dict(zip(keys,expected)))
else:
 assert d["error"]=="native_package_state_unavailable"
 # On supported CI require actual success, rather than vacuous unavailable pass.
 if os.environ.get("CI")=="true":raise AssertionError("Native package-state collector unavailable on supported CI host")
 print("Native package-state refusal verified")
assert run("update","native","/tmp/status").returncode==2
