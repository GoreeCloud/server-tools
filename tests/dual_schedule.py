import json,pathlib,subprocess,sys,tempfile,time
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"task",*map(str,a)],capture_output=True,text=True,timeout=15)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-dual-schedule-") as d:
 p=pathlib.Path(d);f=p/"queue.v1";copy=p/"queue.checkpoint.v1"
 call("init",p)
 call("schedule-set",p,"diagnose",60)
 v=call("schedule-set",p,"snapshot",120)
 assert v["schedule"] is None and [s["kind"] for s in v["schedules"]]==["snapshot","diagnose"]
 assert f.read_text().startswith("gc-server-task-queue-v3\n")
 assert call("schedule-set",p,"snapshot",300,code=1)["error"]=="schedule_already_configured"
 now=int(time.time())
 f.write_text(f"gc-server-task-queue-v3\nschedule\tsnapshot\t120\t{now-500}\t{now-380}\nschedule\tdiagnose\t60\t{now-600}\t{now-540}\n")
 assert call("schedule-tick",p)["job"]["kind"]=="diagnose"
 assert call("schedule-tick",p)["job"]["kind"]=="snapshot"
 assert call("schedule-tick",p)["decision"]=="not_due"
 assert len(call("list",p)["jobs"])==2
 v=call("capacity",p);assert v["remaining_slots"]==126 and v["pending_jobs"]==2 and v["active_schedules"]==2
 raw=f.read_bytes()
 stage=p/"queue.next";stage.write_text("synthetic interrupted stage");stage.chmod(0o600)
 assert call("capacity",p)["uncommitted_stage_present"]
 assert call("checkpoint",p,code=1)["error"]=="queue_stage_exists_or_unavailable"
 assert not copy.exists()
 call("recover",p)
 assert call("checkpoint",p)["checkpoint_state"]=="matches_current"
 assert copy.read_bytes()==raw and copy.stat().st_mode&0o777==0o600
 assert call("checkpoint",p,code=1)["error"]=="queue_checkpoint_exists"
 call("cancel",p,1)
 assert call("capacity",p)["checkpoint_state"]=="differs_from_current" and copy.read_bytes()==raw
 v=call("schedule-stop",p,"diagnose");assert v["schedule"]["kind"]=="snapshot"
 assert f.read_text().startswith("gc-server-task-queue-v2\n")
 call("schedule-stop",p)
 assert f.read_text().startswith("gc-server-task-queue-v1\n")
 assert len(call("list",p)["jobs"])==2
 assert copy.read_bytes()==raw
 copy.chmod(0o644)
 assert call("capacity",p,code=1)["error"]=="unsafe_queue_file"
 assert len(call("list",p)["jobs"])==2
print("Dual schedules, oldest-due selection, selective stop, interrupted-stage refusal, non-overwriting checkpoint and capacity passed")
