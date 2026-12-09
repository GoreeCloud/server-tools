import json,os,pathlib,subprocess,sys,tempfile,time
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"task",*map(str,a)],capture_output=True,text=True,timeout=15)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-schedule-test-") as d:
 p=pathlib.Path(d);f=p/"queue.v1"
 assert call("init",p)["initialized"]
 assert call("schedule-status",p)["schedule"] is None
 assert call("schedule-set",p,"snapshot",59,code=2)["error"]=="invalid_schedule_interval"
 assert call("schedule-set",p,"shell",60,code=2)["error"]=="invalid_task_kind"
 s=call("schedule-set",p,"snapshot",60)["schedule"]
 assert s["next_due_unix_seconds"]-s["last_committed_unix_seconds"]==60
 assert call("schedule-set",p,"snapshot",60,code=1)["error"]=="schedule_already_configured"
 assert call("schedule-tick",p)["decision"]=="not_due"
 assert call("list",p)["jobs"]==[]
 def due():
  lines=f.read_text().splitlines()
  now=int(time.time())
  lines[1]=f"schedule\tsnapshot\t60\t{now-600}\t{now-540}"
  f.write_text("\n".join(lines)+"\n")
 # Simulate elapsed time using only this disposable fixture, no host clock changes.
 due()
 stage=p/"queue.next";stage.write_text("synthetic incomplete stage");stage.chmod(0o600)
 before=f.read_bytes()
 assert call("schedule-tick",p,code=1)["error"]=="queue_stage_exists_or_unavailable"
 assert f.read_bytes()==before
 assert call("recover",p)["discarded_uncommitted_stage"]
 assert call("schedule-status",p)["schedule"]["next_due_unix_seconds"]<int(time.time())
 v=call("schedule-tick",p)
 assert v["decision"]=="enqueued" and v["job"]["id"]==1 and not v["automatic_execution"]
 assert call("schedule-tick",p)["decision"]=="not_due"
 due()
 assert call("schedule-tick",p)["decision"]=="pending_job"
 assert len(call("list",p)["jobs"])==1
 assert call("run-next",p)["job"]["state"]=="completed"
 assert call("schedule-tick",p)["job"]["id"]==2
 assert call("cancel",p,2)["job"]["state"]=="cancelled"
 assert call("schedule-status",p)["schedule"] is not None
 # A future last-commit timestamp detects backward-clock evidence.
 lines=f.read_text().splitlines();future=int(time.time())+600
 lines[1]=f"schedule\tsnapshot\t60\t{future}\t{future+60}"
 f.write_text("\n".join(lines)+"\n")
 assert call("schedule-tick",p,code=1)["error"]=="schedule_clock_regressed"
 assert call("schedule-stop",p)["schedule"] is None
 assert f.read_text().startswith("gc-server-task-queue-v1\n")
 assert len(call("list",p)["jobs"])==2
 assert call("schedule-tick",p)["decision"]=="not_configured"
 assert f.stat().st_mode&0o777==0o600
print("TaskEngine schedule configuration, due/coalesced tick, stage recovery, overlap prevention, clock regression and legacy preservation passed")
