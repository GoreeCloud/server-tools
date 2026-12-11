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

assert inv["schema"]==2 and inv["targets"]==list(m.TARGETS)
assert inv["tree_edges"]=={"tree":"normal,build,dev","release_tree":"normal,build"}
by_ref={c["bom-ref"]:c for c in bom["components"]}
by_ref[bom["metadata"]["component"]["bom-ref"]]=bom["metadata"]["component"]
for package in inv["packages"]:
    props={p["name"]:p["value"] for p in by_ref[package["purl"]]["properties"]}
    for arch in m.TARGETS.values():
        assert type(package[f"in_linux_{arch}_tree"]) is bool
        assert type(package[f"in_linux_{arch}_release_tree"]) is bool
        assert not package[f"in_linux_{arch}_release_tree"] or package[f"in_linux_{arch}_tree"]
        for scope in ("tree","release_tree"):
            assert props[f"goreecloud:linux-{arch}-{scope.replace('_','-')}"]==str(package[f"in_linux_{arch}_{scope}"]).lower()
fixture={("fixture","1.0"):{}}
assert m.parse_tree("fixture v1.0\n\nfixture v1.0 (*)\n",fixture)=={("fixture","1.0")}
for bad in ("","unknown v1.0\n","fixture v2.0\n","fixture v1.0 unexpected\n"):
    reject(lambda:m.parse_tree(bad,fixture))
# Exercise actual independent Cargo tree collection for every target/scope.
assert m.generate()==inv
print("Dual-target release/development tree membership and malformed-tree fixtures passed")
