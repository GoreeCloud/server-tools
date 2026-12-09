import json,os,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a,code=0):
 r=subprocess.run([binary,*map(str,a)],capture_output=True,text=True,timeout=5,env={"PATH":"/nonexistent","LC_ALL":"C"})
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-private-") as d:
 p=pathlib.Path(d);q=p/"queue";q.mkdir(mode=0o700)
 old=os.umask(0o777)
 try:assert run("task","init",q)["initialized"]
 finally:os.umask(old)
 f=q/"queue.v1";raw=f.read_bytes()
 assert f.stat().st_mode&0o777==0o600
 assert run("task","list",q)["jobs"]==[]
 # Hardlinked committed file, FIFO, directory and symlink must all refuse.
 link=q/"second";os.link(f,link)
 assert run("task","list",q,code=1)["error"]=="unsafe_queue_file"
 link.unlink();f.rename(q/"saved")
 for kind in ("fifo","directory","symlink"):
  if kind=="fifo":os.mkfifo(f,0o600)
  elif kind=="directory":f.mkdir(mode=0o700)
  else:f.symlink_to(q/"saved")
  assert run("task","list",q,code=1)["error"]=="unsafe_queue_file"
  if kind=="directory":f.rmdir()
  else:f.unlink()
 (q/"saved").rename(f)
 # A stage symlink is never followed or removed by recovery.
 stage=q/"queue.next";stage.symlink_to(f)
 assert run("task","recover",q,code=1)["error"]=="unsafe_queue_file"
 assert stage.is_symlink() and f.read_bytes()==raw
 stage.unlink()
 alias=p/"alias";alias.symlink_to(q,target_is_directory=True)
 assert run("task","list",alias,code=1)["error"]=="private_absolute_queue_required"
 # Parent symlink also refused.
 assert run("task","list",alias/"child",code=1)["error"]=="private_absolute_queue_required"
 assert run("task","list",q)["jobs"]==[]
print("Private state native locking, exact mode, hardlink/FIFO/directory/symlink and unsafe stage rejection passed")
