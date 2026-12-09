import json,os,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
def sample():
 s=os.statvfs("/")
 return (s.f_frsize*s.f_blocks,(s.f_blocks-s.f_bfree)*s.f_frsize,s.f_bavail*s.f_frsize,(s.f_bfree-s.f_bavail)*s.f_frsize)
before=sample()
r=subprocess.run([binary,"storage","native"],capture_output=True,text=True,timeout=8,env={"PATH":"/nonexistent","LC_ALL":"C"})
after=sample()
assert r.returncode==0,(r.returncode,r.stdout,r.stderr)
d=json.loads(r.stdout)
values=tuple(d[k] for k in ("total_bytes","used_bytes","available_bytes","free_not_available_bytes"))
assert values[0]==sum(values[1:])
assert d["use_percent"]==(100*values[1]+values[1]+values[2]-1)//(values[1]+values[2])
assert not d["external_command_used"] and not d["local_filesystem_verified"]
assert d["source"]=="statvfs"
if before==after: assert values==before,(values,before)
q=subprocess.run(["/usr/bin/df","--local","-B1","--output=size,used,avail,pcent","--","/"],capture_output=True,text=True,timeout=5,env={"LC_ALL":"C","PATH":"/usr/bin:/bin"})
if q.returncode==0 and len(q.stdout.splitlines())==2:
 legacy=tuple(int(x.rstrip("%")) for x in q.stdout.splitlines()[1].split())
 assert len(legacy)==4 and legacy[0]==d["total_bytes"]
 if before==after==sample():assert legacy==(values[0],values[1],values[2],d["use_percent"])
 print("Legacy df total and conditional stable-sample parity checked")
assert subprocess.run([binary,"storage","native","/private"],capture_output=True,timeout=5).returncode==2
print("Native statvfs root capacity, arithmetic, independent Python and unavailable PATH passed")
