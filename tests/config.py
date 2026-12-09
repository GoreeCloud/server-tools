import hashlib,json,pathlib,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def call(*a,code=0):
 r=subprocess.run([binary,"config",*map(str,a)],capture_output=True,text=True,timeout=20)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
def verify(p,code=0):
 r=subprocess.run([binary,"recovery","verify",str(p)],capture_output=True,text=True,timeout=20)
 assert r.returncode==code,(r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-config-test-") as d:
 p=pathlib.Path(d)
 original=call("init",p)["policy"]
 live=p/"policy.v1"
 raw=live.read_bytes()
 assert original["sha256"]==hashlib.sha256(raw).hexdigest()
 assert call("inspect",p)["policy"]==original
 assert call("checkpoint",p)["checkpoint_verified"]
 assert verify(p)["recovery_copy_state"]=="not_created"
 assert call("diff",p)["state"]=="unchanged"
 assert call("set",p,80,90,"0"*64,code=1)["error"]=="policy_expected_digest_mismatch"
 assert live.read_bytes()==raw
 changed=call("set",p,80,90,original["sha256"])["policy"]
 assert call("diff",p)["state"]=="policy_drift_observed"
 assert call("assess",p)["global_policy_changed"] is False
 assert call("restore-copy",p)["restored_copy_verified"]
 assert (p/"restored.policy").read_bytes()==raw
 v=verify(p);assert v["recovery_copy_state"]=="verified" and v["policy_drift_observed"] and not v["host_recovery_verified"]
 copy=p/"restored.policy";copy.write_text(copy.read_text().replace("warning_percent=85","warning_percent=84"))
 assert verify(p,1)["error"]=="restored_copy_mismatch"
 copy.write_bytes(raw)
 assert call("inspect",p)["policy"]==changed
 assert call("restore-copy",p,code=1)["error"]=="policy_target_exists_or_unavailable"
 assert call("checkpoint",p,code=1)["error"]=="policy_target_exists_or_unavailable"
 stage=p/"policy.next";stage.write_text("incomplete");stage.chmod(0o600)
 assert call("set",p,81,91,changed["sha256"],code=1)["error"]=="policy_target_exists_or_unavailable"
 assert call("recover",p)["discarded_uncommitted_stage"]
 c=p/"checkpoint.v1";c.write_text(c.read_text().replace("warning_percent=85","warning_percent=84"))
 assert call("diff",p,code=1)["error"]=="checkpoint_digest_mismatch"
 assert verify(p,1)["error"]=="checkpoint_digest_mismatch"
 assert call("restore-copy",p,code=1)["error"]=="checkpoint_digest_mismatch"
 assert live.stat().st_mode & 0o777==0o600
 live.rename(p/"original");live.symlink_to(p/"original")
 assert call("inspect",p,code=1)["error"]=="unsafe_queue_file"
print("ConfigGuard compare-and-set, baseline drift, independent digest, verified restore copy, corruption and stage recovery passed")
