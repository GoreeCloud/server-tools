import hashlib,json,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"task",*map(str,a)],capture_output=True,text=True,timeout=15)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-rollover-") as d:
 p=pathlib.Path(d);f=p/"queue.v1";archive=p/"queue.archive.v1";nextq=p/"next-queue"
 call("init",p)
 assert call("rollover-plan",p,code=1)["error"]=="empty_queue"
 call("submit",p,"snapshot")
 assert call("rollover-plan",p,code=1)["error"]=="pending_jobs"
 call("cancel",p,1)
 call("schedule-set",p,"snapshot",60)
 assert call("rollover-plan",p,code=1)["error"]=="stop_schedules_before_rollover"
 call("schedule-stop",p)
 # Explicit disposable full-capacity terminal fixture.
 raw=("gc-server-task-queue-v1\n"+"".join(f"{i}\tdiagnose\tcompleted\tno_flagged_findings\n" for i in range(1,129))).encode()
 f.write_bytes(raw);expected=hashlib.sha256(raw).hexdigest()
 assert call("rollover-plan",p)["sha256"]==expected
 assert call("seal",p,"A"*64,code=2)["error"]=="invalid_queue_digest"
 assert call("seal",p,"0"*64,code=1)["error"]=="queue_expected_digest_mismatch"
 assert not archive.exists()
 assert call("successor",p,expected,code=1)["error"]=="queue_not_sealed"
 stage=p/"queue.next";stage.write_text("partial");stage.chmod(0o600)
 assert call("seal",p,expected,code=1)["error"]=="queue_stage_exists_or_unavailable"
 call("recover",p)
 # Exact archive already present is safe to resume after a pre-seal interruption.
 archive.write_bytes(raw);archive.chmod(0o600)
 v=call("seal",p,expected)
 assert v["state"]=="sealed" and len(v["jobs"])==128 and archive.read_bytes()==raw
 assert f.read_bytes()==b"gc-server-task-sealed-v1\n"+expected.encode()+b"\n"+raw
 for args in [("submit",p,"snapshot"),("schedule-set",p,"snapshot",60),("recover",p),("run-next",p),("init",p)]:
  assert call(*args,code=1)["error"]=="queue_sealed"
 assert call("archive-inspect",p)["sha256"]==expected
 archive.write_bytes(raw.replace(b"no_flagged_findings",b"attention",1))
 assert call("successor",p,expected,code=1)["error"]=="queue_archive_mismatch"
 assert not nextq.exists()
 archive.write_bytes(raw)
 v=call("successor",p,expected)
 assert v["relative_directory"]=="next-queue" and not v["activation_automatic"]
 assert (nextq/"predecessor.v1").read_text()=="gc-server-predecessor-v1\n"+expected+"\n"
 assert nextq.stat().st_mode&0o777==0o700
 assert call("capacity",nextq)["remaining_slots"]==128
 assert call("successor",p,expected,code=1)["error"]=="successor_entry_exists"
 assert call("submit",nextq,"snapshot")["job"]["id"]==1
 assert archive.read_bytes()==raw and len(call("archive-inspect",p)["jobs"])==128
print("Terminal-only rollover, full queue digest, interrupted stage, exact archive, sealed write refusal and single successor passed")
