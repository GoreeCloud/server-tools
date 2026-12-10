import hashlib,importlib.util,io,pathlib,tarfile,tempfile,json
root=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("release_evidence",root/"tools/release_evidence.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def reject(fn):
 try:fn()
 except ValueError:return
 raise AssertionError("expected refusal")
with tempfile.TemporaryDirectory() as tmp:
 p=pathlib.Path(tmp);source=p/"example-1.0.0";source.mkdir();f=source/"Cargo.toml";f.write_bytes(b"fixture")
 archive=p/"example-1.0.0.crate"
 def make(name):
  with tarfile.open(archive,"w:gz") as t:
   b=b"fixture";i=tarfile.TarInfo(name);i.size=len(b);t.addfile(i,io.BytesIO(b))
  return hashlib.sha256(archive.read_bytes()).hexdigest()
 d=make("example-1.0.0/Cargo.toml")
 assert m.verify_archive(archive,source,source.name,d)==1
 reject(lambda:m.verify_archive(archive,source,source.name,"0"*64))
 f.write_bytes(b"changed")
 reject(lambda:m.verify_archive(archive,source,source.name,d))
 f.write_bytes(b"fixture");extra=source/"extra";extra.write_bytes(b"x")
 reject(lambda:m.verify_archive(archive,source,source.name,d))
 extra.unlink();f.unlink();f.symlink_to(archive)
 reject(lambda:m.verify_archive(archive,source,source.name,d))
 f.unlink();f.write_bytes(b"fixture")
 bad=make("example-1.0.0/../Cargo.toml")
 reject(lambda:m.verify_archive(archive,source,source.name,bad))
inv=json.loads((root/"release/dependency-inventory.json").read_text())
bom=json.loads((root/"release/sbom.cdx.json").read_text())
assert bom==m.sbom(inv)
refs={c["bom-ref"] for c in bom["components"]}|{bom["metadata"]["component"]["bom-ref"]}
assert len(refs)==len(inv["packages"])
assert {d["ref"] for d in bom["dependencies"]}==refs
assert all(set(d["dependsOn"])<=refs for d in bom["dependencies"])
assert not inv["candidate_qualified"] and not inv["vulnerability_scan_performed"]
print("Release evidence: corruption, extra files, symlink, traversal, SBOM graph checks passed")
