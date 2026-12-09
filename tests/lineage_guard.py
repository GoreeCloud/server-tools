import fcntl,hashlib,json,os,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"task",*map(str,a)],capture_output=True,text=True,timeout=20)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
def put(p,b):
 p.write_bytes(b);p.chmod(0o600)
with tempfile.TemporaryDirectory(prefix="gc-lineage-guard-") as d:
 root=pathlib.Path(d)
 call("init",root);call("submit",root,"snapshot");call("cancel",root,1)
 raw=(root/"queue.v1").read_bytes();digest=hashlib.sha256(raw).hexdigest()
 # Interrupted seal: exact archive freezes normal mutations but permits stage recovery.
 put(root/"queue.archive.v1",raw)
 put(root/"queue.next",b"interrupted seal")
 for args in [("submit",root,"snapshot"),("schedule-set",root,"snapshot",60),("checkpoint",root)]:
  assert call(*args,code=1)["error"]=="queue_seal_pending"
 assert call("list",root)["jobs"][0]["state"]=="cancelled"
 call("recover",root)
 assert (root/"queue.v1").read_bytes()==raw
 call("seal",root,digest);call("successor",root,digest)
 child=root/"next-queue";f=child/"queue.v1";marker=child/"predecessor.v1"
 original=f.read_bytes();mark=marker.read_bytes()
 # No queue mutation while parent is locked.
 fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
 try:
  fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  assert call("submit",child,"snapshot",code=1)["error"]=="queue_busy_or_lock_failed"
 finally:os.close(fd)
 put(marker,b"gc-server-predecessor-v1\n"+b"0"*64+b"\n")
 assert call("submit",child,"snapshot",code=1)["error"]=="predecessor_digest_mismatch"
 marker.unlink()
 assert call("list",child,code=1)["error"]=="queue_unavailable"
 put(marker,mark)
 put(root/"queue.archive.v1",raw+b"x")
 assert call("submit",child,"snapshot",code=1)["error"]=="queue_archive_mismatch"
 put(root/"queue.archive.v1",raw)
 assert f.read_bytes()==original
 # A moved successor with its marker is refused even outside the reserved name.
 moved=root/"detached";child.rename(moved)
 assert call("submit",moved,"snapshot",code=1)["error"]=="detached_successor"
 moved.rename(child)
 assert call("submit",child,"snapshot")["job"]["id"]==1
 call("cancel",child,1)
 d2=call("rollover-plan",child)["sha256"]
 call("seal",child,d2);call("successor",child,d2)
 grand=child/"next-queue"
 assert call("capacity",grand)["remaining_slots"]==128
 put(marker,b"bad\n")
 assert call("submit",grand,"snapshot",code=1)["error"]=="predecessor_digest_mismatch"
 assert call("lineage",root,code=1)["error"]=="predecessor_digest_mismatch"
 put(marker,mark)
 assert call("lineage",root)["verified_links"]==2
 assert call("submit",grand,"snapshot")["job"]["id"]==1
with tempfile.TemporaryDirectory(prefix="gc-active-child-") as d:
 p=pathlib.Path(d);call("init",p)
 (p/"next-queue").mkdir(mode=0o700)
 assert call("submit",p,"snapshot",code=1)["error"]=="active_queue_has_successor"
 assert call("init",p/"next-queue",code=1)["error"]=="queue_not_sealed"
print("Task lineage enforcement, ancestor contention, detached/missing/corrupt marker refusal, interrupted seal freeze and multi-generation writes passed")
