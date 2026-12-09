import json,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a):
 r=subprocess.run([binary,*a],capture_output=True,text=True,timeout=8,env={"PATH":"/nonexistent","LC_ALL":"C"})
 assert r.returncode in (0,1),(a,r.returncode,r.stdout,r.stderr)
 return r.returncode,json.loads(r.stdout)
code,c=run("resource","cpu-sample")
if code==0:
 assert 500<=c["elapsed_ms"]<=5000
 assert 9997<=sum(c[k] for k in ["active_bp","idle_bp","iowait_bp","steal_bp"])<=10000
 assert c["logical_cpu_rows"]>=1 and not c["external_command_used"]
else:assert c["error"]=="cpu_sample_unavailable"
code,d=run("storage","io-sample")
if code==0:
 assert 500<=d["elapsed_ms"]<=5000 and d["rows_observed"]>=1
 for k in ("read","write"):
  assert d[k+"_bytes_delta"]%512==0
  assert d[k+"_bytes_per_second_estimate"]==d[k+"_bytes_delta"]*1000//d["elapsed_ms"]
 assert d["layered_devices_may_double_count"] and not d["physical_device_throughput_verified"]
else:assert d["error"]=="disk_sample_unavailable"
def mount_counts():
 rows=[l.split(" - ")[0].split() for l in pathlib.Path("/proc/self/mountinfo").read_text().splitlines()]
 return [len(rows),sum("ro" in r[5].split(",") for r in rows),sum("rw" in r[5].split(",") for r in rows),sum(r[4]=="/" for r in rows)]
before=mount_counts();code,m=run("storage","mounts");after=mount_counts()
if code==0:
 assert m["mount_rows"]==m["per_mount_read_only"]+m["per_mount_read_write"]
 if before==after:assert [m[k] for k in ["mount_rows","per_mount_read_only","per_mount_read_write","root_mountpoint_rows"]]==before
 assert not m["paths_included"] and not m["capacity_assessed"]
else:assert m["error"]=="mount_summary_unavailable"
print("Native sampling live schema, arithmetic, mount comparison and unavailable PATH passed")
