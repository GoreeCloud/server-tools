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

# Synthetic ELF headers: never execute fixture bytes.
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)
 header=bytearray(64)
 header[:7]=b"\x7fELF\x02\x01\x01"
 header[16:20]=b"\x03\x00\x3e\x00"
 header[20:24]=b"\x01\x00\x00\x00"
 header[52:54]=b"\x40\x00"
 raw=bytes(header)+b"fixture"
 valid=p/"binary";valid.write_bytes(raw)
 import hashlib,os
 assert b.binary_evidence(valid)=={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
 for offset in (6,16,18,20,52):
  bad=bytearray(raw);bad[offset]^=0xff
  invalid=p/"invalid";invalid.write_bytes(bad)
  reject(lambda:b.binary_evidence(invalid))
 short=p/"short";short.write_bytes(raw[:20])
 reject(lambda:b.binary_evidence(short))
 link=p/"link";link.symlink_to(valid)
 reject(lambda:b.binary_evidence(link))
 fifo=p/"fifo";os.mkfifo(fifo)
 reject(lambda:b.binary_evidence(fifo))
print("Bounded ELF evidence fixtures passed")

with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)/"arm"
 header=bytearray(64)
 header[:7]=b"\x7fELF\x02\x01\x01"
 header[16:20]=b"\x03\x00\xb7\x00"
 header[20:24]=b"\x01\x00\x00\x00"
 header[52:54]=b"\x40\x00"
 p.write_bytes(header)
 assert b.binary_evidence(p,"aarch64-unknown-linux-gnu")["bytes"]==64
 reject(lambda:b.binary_evidence(p,"x86_64-unknown-linux-gnu"))
 reject(lambda:b.binary_evidence(p,"unsupported"))
 header[18:20]=b"\x3e\x00";p.write_bytes(header)
 reject(lambda:b.binary_evidence(p,"aarch64-unknown-linux-gnu"))
print("ARM64 ELF target and cross-target refusal fixtures passed")
