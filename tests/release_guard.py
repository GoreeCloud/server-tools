import importlib.util, pathlib, io, tarfile, tempfile
root=pathlib.Path(__file__).resolve().parents[1]
def load(name):
 spec=importlib.util.spec_from_file_location(name,root/"tools"/(name+".py"))
 m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
b=load("reproducible_build");a=load("advisory_evidence")
def reject(fn):
 try:fn()
 except ValueError:return
 raise AssertionError("expected refusal")
assert b.compare({"a":1},{"a":1})=={"a":1}
reject(lambda:b.compare({"a":1},{"a":2}))
with tempfile.TemporaryDirectory() as d:
 def archive(name):
  stream=io.BytesIO()
  with tarfile.open(fileobj=stream,mode="w") as tar:
   i=tarfile.TarInfo(name);i.size=1;tar.addfile(i,io.BytesIO(b"x"))
  return stream.getvalue()
 p=pathlib.Path(d)
 b.snapshot(archive("Cargo.lock"),p)
 assert (p/"Cargo.lock").read_bytes()==b"x"
 reject(lambda:b.snapshot(archive("../escape"),p))
packages=[{"name":"fixture","version":"1"}]
assert a.parse_response({"results":[{}]},packages)[0]["advisory_ids"]==[]
assert a.parse_response({"results":[{"vulns":[{"id":"RUSTSEC-2000-0001","modified":"2026-01-01T00:00:00Z"}]}]},packages)[0]["advisory_ids"]==["RUSTSEC-2000-0001"]
for bad in [{"results":[]},{"results":[{"next_page_token":"more"}]},{"results":[{"error":"unavailable"}]},{"results":[{"vulns":[{"id":"bad id","modified":"2026-01-01T00:00:00Z"}]}]}]:
 reject(lambda:a.parse_response(bad,packages))
print("ReleaseGuard reproducibility comparison, unsafe source archive, complete advisory response and pagination refusal passed")
