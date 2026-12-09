import json,pathlib,socket,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a,code=0):
 r=subprocess.run([binary,*map(str,a)],capture_output=True,text=True,timeout=5)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with socket.socket() as s:
 s.bind(("127.0.0.1",0));s.listen(1);s.settimeout(3)
 port=s.getsockname()[1]
 d=run("endpoint","check","ipv4",port)
 assert d["state"]=="connected" and not d["application_health_verified"] and not d["port_included"]
 conn,_=s.accept()
 with conn:
  conn.settimeout(2)
  assert conn.recv(1)==b""
# A bound but non-listening socket avoids the race of an unbound port.
with socket.socket() as s:
 s.bind(("127.0.0.1",0))
 assert run("endpoint","check","ipv4",s.getsockname()[1])["state"]=="refused"
assert run("endpoint","check","example.com",80,code=2)["error"]=="invalid_endpoint_family"
assert run("endpoint","check","ipv4",0,code=2)["error"]=="invalid_endpoint_port"
d=run("integration","contract")
c=run("capability","list")["capabilities"]
assert d["capability_count"]==len(c)
assert len(d["mips"])==6 and len(d["partners"])==2
assert all(x["status"]=="not_qualified" for x in d["mips"]+d["partners"])
assert not d["authorization_granted"] and not d["external_invocation_supported"]
assert next(x for x in c if x["id"]=="server.endpoint.check")["risk"]=="local_connectivity_probe"
print("EndpointWatch real loopback handshake/refusal/no payload and CrossEngine contract passed")

# IPv6 fixture is explicitly skipped only when the address family/loopback is unavailable.
import errno
try:
 s6=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
 try:s6.bind(("::1",0))
 except OSError:s6.close();raise
except OSError as e:
 if e.errno not in {errno.EAFNOSUPPORT,errno.EPROTONOSUPPORT,errno.EADDRNOTAVAIL}:raise
 print("IPv6 loopback unavailable: fixture skipped")
else:
 with s6:
  s6.listen(1);s6.settimeout(3)
  v=run("endpoint","check","ipv6",s6.getsockname()[1])
  assert v["state"]=="connected" and v["family"]=="ipv6"
  conn,_=s6.accept()
  with conn:
   conn.settimeout(2);assert conn.recv(1)==b""
 print("IPv6 loopback handshake and no application payload passed")
