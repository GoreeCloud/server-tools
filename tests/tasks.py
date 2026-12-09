import json, os, pathlib, subprocess, sys, tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"task",*map(str,a)],capture_output=True,text=True,timeout=20)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-task-test-") as d:
 p=pathlib.Path(d)
 assert call("init",p)["initialized"]
 assert call("list",p)["jobs"]==[]
 assert call("submit",p,"snapshot")["job"]["id"]==1
 assert call("submit",p,"diagnose")["job"]["id"]==2
 assert call("cancel",p,2)["job"]["state"]=="cancelled"
 assert call("run-next",p)["job"]["state"]=="completed"
 assert call("run-next",p)["job"] is None
 assert call("cancel",p,1,code=1)["error"]=="task_not_queued"
 assert call("submit",p,"shell",code=2)["error"]=="invalid_task_kind"
 assert call("init",p,code=1)["error"]=="queue_directory_not_empty"
 # Competing real flock on the directory, with explicit handshake.
 holder=subprocess.Popen(["/usr/bin/flock",str(p),"/bin/sh","-c","echo locked; read x"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
 try:
  assert holder.stdout.readline().strip()=="locked"
  assert call("list",p,code=1)["error"]=="queue_busy_or_lock_failed"
 finally:
  holder.communicate("\n",timeout=5)
 # Simulated crash fixture, not an actual power failure.
 f=p/"queue.v1";f.write_text(f.read_text()+"3\tdiagnose\trunning\tnone\n")
 assert call("run-next",p,code=1)["error"]=="recovery_required"
 stage=p/"queue.next";stage.write_text("incomplete");stage.chmod(0o600)
 recovered=call("recover",p)
 assert recovered["interrupted"]==1 and recovered["discarded_uncommitted_stage"] and not recovered["automatically_retried"]
 assert call("list",p)["jobs"][2]["state"]=="interrupted"
 assert call("submit",p,"diagnose")["job"]["id"]==4
 assert call("run-next",p)["job"]["state"]=="completed"
 assert (f.stat().st_mode & 0o777)==0o600
 p.chmod(0o755)
 assert call("list",p,code=1)["error"]=="private_queue_mode_required"
 p.chmod(0o700)
 f.rename(p/"original");f.symlink_to(p/"original")
 assert call("list",p,code=1)["error"]=="unsafe_queue_file"
 f.unlink();(p/"original").rename(f)
print("TaskEngine lifecycle, lock contention, crash fixture, mode and symlink rejection passed")
