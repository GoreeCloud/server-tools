import json,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
def snapshot():
 rows={}
 for l in pathlib.Path("/proc/net/dev").read_text().splitlines()[2:]:
  n,v=l.rsplit(":",1);n=n.strip()
  if n!="lo":rows[n]=list(map(int,v.split()))
 return rows
before=snapshot()
r=subprocess.run([binary,"network","rate"],capture_output=True,text=True,timeout=8,env={"PATH":"/nonexistent","LC_ALL":"C"})
after=snapshot()
d=json.loads(r.stdout)
if r.returncode==0:
 assert d["scope"]=="visible_nonloopback_interface_row_sum"
 assert 500<=d["elapsed_ms"]<=5000
 assert d["interfaces_observed"]>=1
 assert not d["identity_included"] and not d["traffic_generated"] and not d["external_command_used"]
 assert d["layered_interfaces_may_double_count"] and not d["physical_link_throughput_verified"]
 for prefix in ("rx","tx"):
  assert d[prefix+"_bytes_per_second_estimate"]==d[prefix+"_bytes_delta"]*1000//d["elapsed_ms"]
 # Outer snapshots bound the inner observed deltas if membership and counters remained stable.
 if before.keys()==after.keys() and all(after[k][j]>=v[j] for k,v in before.items() for j in [0,1,2,3,8,9,10,11]):
  assert d["interfaces_observed"]==len(before)
  for i,field in zip([0,1,2,3,8,9,10,11],["rx_bytes","rx_packets","rx_errors","rx_drops","tx_bytes","tx_packets","tx_errors","tx_drops"]):
   assert 0<=d[field+"_delta"]<=sum(after[k][i]-v[i] for k,v in before.items())
 print("Native network rates: live observations and bounded independent counters passed")
else:
 assert r.returncode==1 and d["error"]=="network_rate_unavailable"
 print("Network sampling unavailable; fail-closed response verified")
assert subprocess.run([binary,"network","rate","eth0"],capture_output=True,timeout=5).returncode==2
