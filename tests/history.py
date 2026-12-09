import hashlib,json,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"history",*map(str,a)],capture_output=True,text=True,timeout=90)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-history-test-") as d:
 p=pathlib.Path(d)
 assert call("init",p)["initialized"]
 assert call("verify",p)["verified_records"]==0
 for i in (1,2):
  e=call("capture",p)["entry"]
  assert e["payload"]["id"]==i and not e["signed"]
  assert hashlib.sha256(json.dumps(e["payload"],separators=(",",":")).encode()).hexdigest()==e["digest"]
 assert call("verify",p)["verified_records"]==2
 assert len(call("list",p)["entries"])==2
 assert call("compare",p,1,2)["same_host_verified"] is False
 assert call("drift",p,1,2)["configuration_drift_proven"] is False
 assert call("forecast",p)["status"] in {"insufficient_samples","reserve_floor_reached"}
 assert call("drift",p,2,1,code=2)["error"]=="invalid_history_order"
 assert call("compare",p,2,1,code=2)["error"]=="invalid_history_order"
 f=p/"history.v1";original=f.read_text();rows=original.splitlines()
 fields=rows[1].split("\t");fields[1]=str(int(fields[1])+1);rows[1]="\t".join(fields)
 f.write_text("\n".join(rows)+"\n")
 assert call("verify",p,code=1)["error"]=="history_digest_mismatch"
 assert call("forecast",p,code=1)["error"]=="history_digest_mismatch"
 assert call("drift",p,1,2,code=1)["error"]=="history_digest_mismatch"
 f.write_text(original)
 stage=p/"history.next";stage.write_text("incomplete");stage.chmod(0o600)
 assert call("capture",p,code=1)["error"]=="history_stage_exists_or_unavailable"
 assert call("recover",p)["discarded_uncommitted_stage"]
 assert call("verify",p)["verified_records"]==2
 assert f.stat().st_mode & 0o777==0o600
 f.rename(p/"original");f.symlink_to(p/"original")
 assert call("list",p,code=1)["error"]=="unsafe_queue_file"
print("TimeTrace history capture, independent digest, comparison, corruption rejection, recovery and symlink tests passed")
