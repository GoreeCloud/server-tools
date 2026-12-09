import hashlib,json,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"task",*map(str,a)],capture_output=True,text=True,timeout=20)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
def seal(p):
 call("init",p);call("submit",p,"snapshot");call("cancel",p,1)
 d=call("rollover-plan",p)["sha256"];call("seal",p,d);return d
def put(p,s):
 p.write_text(s);p.chmod(0o600)
with tempfile.TemporaryDirectory(prefix="gc-lineage-") as d:
 p=pathlib.Path(d);h=seal(p);child=p/"next-queue"
 assert call("lineage",p)["state"]=="sealed_tip"
 child.mkdir(mode=0o700)
 # Unmarked existing queue, mismatched marker, and extra entries are refused.
 put(child/"queue.v1","gc-server-task-queue-v1\n")
 assert call("successor-recover",p,h,code=1)["error"]=="successor_unmarked_queue"
 (child/"queue.v1").unlink()
 put(child/"predecessor.v1","gc-server-predecessor-v1\n"+"0"*64+"\n")
 assert call("successor-recover",p,h,code=1)["error"]=="predecessor_digest_mismatch"
 assert call("lineage",p,code=1)["error"]=="predecessor_digest_mismatch"
 (child/"predecessor.v1").unlink()
 put(child/"extra","synthetic")
 assert call("successor-recover",p,h,code=1)["error"]=="successor_recovery_extra_entries"
 (child/"extra").unlink()
 # Safe empty directory and marker-only recovery.
 put(child/"predecessor.v1","gc-server-predecessor-v1\n"+h+"\n")
 assert call("lineage",p,code=1)["error"]=="queue_unavailable"
 assert call("successor-recover",p,"0"*64,code=1)["error"]=="queue_expected_digest_mismatch"
 r=call("successor-recover",p,h);assert not r["marker_created"] and r["queue_created"]
 r=call("successor-recover",p,h);assert not r["marker_created"] and not r["queue_created"]
 r=call("lineage",p);assert r["generations"]==2 and r["verified_links"]==1 and r["state"]=="active_tip"
 call("submit",child,"snapshot")
 assert call("successor-recover",p,h,code=1)["error"]=="successor_not_empty"
 call("cancel",child,1)
 h2=call("rollover-plan",child)["sha256"];call("seal",child,h2)
 # Equal historical content may produce equal digests; identity is not attested.
 grand=child/"next-queue";grand.mkdir(mode=0o700)
 r=call("successor-recover",child,h2);assert r["marker_created"] and r["queue_created"]
 r=call("lineage",p);assert r["generations"]==3 and r["verified_links"]==2
 assert call("lineage",child)["start_predecessor_marker_present"]
 assert not call("lineage",child)["start_predecessor_verified"]
 put(grand/"queue.next","synthetic stage")
 assert call("lineage",p,code=1)["error"]=="lineage_uncommitted_stage"
 call("recover",grand)
 put(grand/"predecessor.v1","bad\n")
 assert call("lineage",p,code=1)["error"]=="predecessor_digest_mismatch"
 assert (p/"queue.archive.v1").exists() and (child/"queue.archive.v1").exists()
print("Lineage traversal, marker-only/empty recovery, idempotent empty verification, tamper/stage/extra-entry refusal passed")
# A separate disposable deep chain tests the exact depth boundary and busy/unsafe nodes.
import fcntl,os
with tempfile.TemporaryDirectory(prefix="gc-lineage-bound-") as d:
 root=pathlib.Path(d);h=seal(root)
 raw=(root/"queue.archive.v1").read_bytes();sealed=(root/"queue.v1").read_bytes()
 current=root
 for _ in range(15):
  child=current/"next-queue";child.mkdir(mode=0o700)
  put(child/"predecessor.v1","gc-server-predecessor-v1\n"+h+"\n")
  put(child/"queue.v1",sealed.decode())
  put(child/"queue.archive.v1",raw.decode())
  current=child
 assert call("lineage",root)["generations"]==16
 fd=os.open(current,os.O_RDONLY|os.O_DIRECTORY)
 try:
  fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  assert call("lineage",root,code=1)["error"]=="successor_busy_or_lock_failed"
 finally:os.close(fd)
 child=current/"next-queue";child.mkdir(mode=0o700)
 assert call("lineage",root,code=1)["error"]=="lineage_depth_limit"
 child.rmdir()
 current.chmod(0o755)
 assert call("lineage",root,code=1)["error"]=="unsafe_successor_directory"
 current.chmod(0o700)
print("Lineage exact 16-generation limit, child lock contention and unsafe directory rejection passed")
