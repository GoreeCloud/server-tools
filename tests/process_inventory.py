import json,pathlib,subprocess,sys,time,os
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a):
 return subprocess.run([binary,*a],capture_output=True,text=True,timeout=10,env={"PATH":"/nonexistent","LC_ALL":"C"})
# Spawn an owned, known sleeping process; never inspect its command line.
child=subprocess.Popen([sys.executable,"-c","import time;time.sleep(10)"])
try:
 r=run("process","inventory")
 assert r.returncode==0,(r.returncode,r.stdout,r.stderr)
 d=json.loads(r.stdout)
 keys=["running_or_runnable","sleeping","uninterruptible","stopped_or_traced","zombie","idle","other_state"]
 assert d["observed_entries"]==sum(d[k] for k in keys)
 assert d["visible_entries"]==d["observed_entries"]+d["unavailable_entries"]
 assert 0<d["visible_entries"]<=4096 and d["observed_thread_count_sum"]>=d["observed_entries"]
 assert d["sleeping"]>=1
 assert not d["process_identifiers_included"] and not d["command_lines_read"] and not d["environment_read"] and not d["external_command_used"]
 assert not d["complete_host_visibility_verified"]
 assert run("process","inventory","/private").returncode==2
 print("Native process inventory live invariants, owned child fixture and unavailable PATH passed")
finally:
 child.terminate();child.wait(timeout=5)
