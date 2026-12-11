import copy,importlib.util,json,pathlib,sys,tempfile
root=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"tools"))
import compare_build_manifests as c
import license_notices as n
def reject(f):
    try:f()
    except ValueError:return
    raise AssertionError("expected refusal")
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d);(p/"LICENSE").write_bytes(b"fixture\n")
    assert n.collect(p,("LICENSE",))==[("LICENSE",b"fixture\n")]
    (p/"NOTICE").write_bytes(b"extra")
    reject(lambda:n.collect(p,("LICENSE",)))
a={"schema":1,"source_commit":"a"*40,"cargo_lock_sha256":"b"*64,"target":"x86_64-unknown-linux-gnu","rustc":"rustc 1.85.0 fixture","cargo":"cargo 1.85.0 fixture","source_date_epoch":1,"scope":"same_host_two_clean_builds_distinct_source_and_target_paths","binary_manifests":{k:{"bytes":1,"sha256":"c"*64} for k in ("gc-server","gc-serverd")},"byte_identity_verified":True,"independent_host_verified":False,"signed_provenance":False,"candidate_qualified":False}
assert c.compare(a,copy.deepcopy(a))["manifest_values_match"]
for key,value in [("source_commit","d"*40),("candidate_qualified",True),("source_date_epoch",2),("cargo_lock_sha256","e"*64)]:
    b=copy.deepcopy(a);b[key]=value;reject(lambda:c.compare(a,b))
b=copy.deepcopy(a);b["binary_manifests"]["gc-server"]["sha256"]="e"*64
reject(lambda:c.compare(a,b))
reject(lambda:json.loads('{"a":1,"a":2}',object_pairs_hook=c.unique))
print("Notice file-set and unsigned manifest equality/refusal fixtures passed")

with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)
    valid=p/"valid.json"
    valid.write_text(json.dumps(a))
    assert c.read(valid)==a
    (p/"empty").touch()
    reject(lambda:c.read(p/"empty"))
    (p/"large").write_bytes(b"x"*(c.MAX_MANIFEST_BYTES+1))
    reject(lambda:c.read(p/"large"))
    (p/"link").symlink_to(valid)
    reject(lambda:c.read(p/"link"))
    import os
    os.mkfifo(p/"fifo")
    reject(lambda:c.read(p/"fifo"))
    (p/"deep").write_bytes(b"["*2000+b"]"*2000)
    reject(lambda:c.read(p/"deep"))
print("Bounded manifest read fixtures passed")

arm=copy.deepcopy(a);arm["target"]="aarch64-unknown-linux-gnu"
assert c.compare(arm,copy.deepcopy(arm))["target"]=="aarch64-unknown-linux-gnu"
reject(lambda:c.compare(a,arm))
other=copy.deepcopy(a);other["target"]="unsupported"
reject(lambda:c.validate(other))
print("Same-target manifest comparison and cross-target refusal passed")
