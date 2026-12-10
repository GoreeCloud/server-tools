import collections,json,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
args=["/usr/bin/journalctl","--system","--no-pager","--quiet","--since=-1h","--lines=100","--output=export","--output-fields=PRIORITY"]
env={"PATH":"/nonexistent","LC_ALL":"C","SYSTEMD_COLORS":"0","SYSTEMD_PAGER":"cat"}
def independent():
 r=subprocess.run(args,capture_output=True,timeout=8,env=env)
 if r.returncode!=0:return None
 if r.stdout and not r.stdout.endswith(b"\n\n"):return None
 rows={}
 for record in r.stdout.split(b"\n\n"):
  if not record:continue
  fields={}
  for l in record.split(b"\n"):
   if b"=" not in l:return None
   k,v=l.split(b"=",1)
   if k in fields:return None
   fields[k]=v
  c=fields.get(b"__CURSOR")
  p=fields.get(b"PRIORITY")
  if not c or c in rows or (p is not None and p not in tuple(bytes([n]) for n in range(48,56))):return None
  rows[c]=None if p is None else int(p)
 return rows
a=independent()
r=subprocess.run([binary,"logs","inspect"],capture_output=True,text=True,timeout=8,env=env)
b=independent()
d=json.loads(r.stdout)
if r.returncode==0:
 assert d["sampled"]==sum(d["priority_counts"])+d["unclassified"]<=100
 assert d["cap_reached"]==(d["sampled"]==100)
 assert not d["identity_included"] and not d["messages_included"] and not d["complete_journal_coverage"]
 if a is not None and a==b:
  c=collections.Counter(a.values())
  assert d["priority_counts"]==[c[i] for i in range(8)] and d["unclassified"]==c[None]
  print("LogStream stable independent priority comparison passed:",d["sampled"],"records")
 else:print("LogStream live schema passed; enclosing sample changed or unavailable")
else:
 assert r.returncode==1 and d["error"]=="journal_unavailable"
 print("LogStream unavailable/refusal verified")
assert subprocess.run([binary,"logs","inspect","arbitrary"],capture_output=True,timeout=5).returncode==2
