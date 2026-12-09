import hashlib,json,pathlib,sqlite3,subprocess,sys,tempfile
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*a,code=0):
 r=subprocess.run([binary,*map(str,a)],capture_output=True,text=True,timeout=30)
 assert r.returncode==code,(a,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
with tempfile.TemporaryDirectory(prefix="gc-data-") as d:
 p=pathlib.Path(d);db=p/"database.sqlite"
 with sqlite3.connect(db) as c:
  c.execute("create table sample(value text)")
  c.execute("insert into sample values ('synthetic-private-marker')")
 c.close();db.chmod(0o600)
 raw=db.read_bytes()
 v=run("data","inspect",p);assert v["state"]=="selected_header_checks_passed" and not v["integrity_check_performed"]
 assert v["page_size_bytes"]*v["file_pages"]==len(raw) and db.read_bytes()==raw
 assert "synthetic-private-marker" not in json.dumps(v)
 stage=p/"database.sqlite-journal";stage.touch()
 assert run("data","inspect",p,code=1)["error"]=="database_sidecar_present";stage.unlink()
 db.write_bytes(b"X"+raw[1:]);assert run("data","inspect",p,code=1)["error"]=="unsupported_database_header"
 db.write_bytes(raw);db.chmod(0o644);assert run("data","inspect",p,code=1)["error"]=="unsafe_queue_file"
with tempfile.TemporaryDirectory(prefix="gc-fleet-") as d:
 p=pathlib.Path(d);assert run("fleet","init",p)["initialized"]
 assert run("fleet","list",p)["entries"]==[]
 v=run("fleet","stage",p,1);assert v["state"]=="unverified_candidate" and not v["remote_authorized"]
 raw=(p/"slot-1.v1").read_bytes();digest,body=raw.split(b"\n",1);assert hashlib.sha256(body).hexdigest()==digest.decode()==v["sha256"]
 assert run("fleet","stage",p,1,code=1)["error"]=="fleet_slot_used"
 assert run("fleet","retire",p,1,"0"*64,code=1)["error"]=="fleet_expected_digest_mismatch"
 assert run("fleet","retire",p,1,v["sha256"])["state"]=="retired_locally"
 assert run("fleet","list",p)["entries"][0]["state"]=="retired_locally"
 assert run("fleet","stage",p,1,code=1)["error"]=="fleet_slot_used"
 (p/"slot-1.retired").write_text("invalid\n")
 assert run("fleet","list",p,code=1)["error"]=="fleet_retirement_mismatch"
 assert run("fleet","stage",p,17,code=2)["error"]=="invalid_fleet_slot"
print("DataOps real offline SQLite fixture and Fleet candidate/retirement lifecycle passed")
