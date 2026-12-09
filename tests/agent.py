import json,os,pathlib,secrets,socket,subprocess,sys,time
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a,code=0):
 r=subprocess.run([binary,*map(str,a)],capture_output=True,text=True,timeout=5,env={"PATH":"/nonexistent","LC_ALL":"C"})
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
c=run("contract")
assert not c["mutation_supported"] and not c["remote_transport_supported"] and c["peer_policy"]=="same_nonroot_uid"
name=secrets.token_hex(16);addr="\0goreecloud.serverd.v1."+name
assert run("serve","/tmp/not-a-socket",1,code=2)["error"]=="invalid_agent_name"
assert run("serve",name,33,code=2)["error"]=="invalid_agent_budget"
assert run("request",name,"shell",code=2)["error"]=="unsupported_request"
if os.geteuid()==0:
 assert run("serve",name,1,code=1)["error"]=="unprivileged_same_uid_required"
 raise SystemExit("Agent root refusal passed; nonroot lifecycle fixture not executed")
p=subprocess.Popen([binary,"serve",name,"9"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
try:
 # Retry absent address only; first successful connect counts toward budget.
 deadline=time.monotonic()+4
 while True:
  try:
   d=run("request",name,"ping")
   break
  except AssertionError as e:
   if "agent_connect_failed" not in str(e) or time.monotonic()>=deadline:raise
   time.sleep(.02)
 assert d["ok"] and d["result"]["state"]=="responding"
 assert run("serve",name,1,code=1)["error"]=="agent_bind_failed"
 def exchange(data):
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
   s.settimeout(3);s.connect(addr);s.sendall(data);s.shutdown(socket.SHUT_WR);out=b""
   while True:
    b=s.recv(4096)
    if not b:break
    out+=b
   return json.loads(out)
 assert run("request",name,"snapshot")["ok"]
 assert run("request",name,"memory")["ok"]
 assert run("request",name,"network-sockets")["ok"]
 assert exchange(b"x"*65)["error"]=="frame_too_large"
 assert exchange(b"shell\n")["error"]=="unsupported_request"
 assert exchange(b"ping\nsnapshot\n")["error"]=="unsupported_request"
 # A client withholding EOF must not keep the session occupied forever.
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
  s.settimeout(3);s.connect(addr);s.sendall(b"ping\n")
  start=time.monotonic()
  try:assert s.recv(1)==b""
  except ConnectionResetError:pass
  assert time.monotonic()-start<2.5
 assert run("request",name,"ping")["ok"]
 out,err=p.communicate(timeout=5);assert p.returncode==0,(out,err)
 d=json.loads(out);assert d["accepted_connections"]==9 and d["responses_written"]==8
 assert run("request",name,"ping",code=1)["error"]=="agent_connect_failed"
 print("Agent nonroot same-UID lifecycle, duplicate bind, exact allowlist, stalled client deadline, budget and address cleanup passed")
finally:
 if p.poll() is None:p.terminate();p.wait(timeout=5)
