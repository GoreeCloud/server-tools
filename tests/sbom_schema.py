import copy, pathlib,sys,tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
import sbom_schema as s
from jsonschema import ValidationError
directory=pathlib.Path(sys.argv[1])
store=s.schemas(directory)
raw,bom=s.read(s.ROOT/"release/sbom.cdx.json")
s.validate(bom,store)
for key,value in [("bomFormat","SPDX"),("specVersion","1.7"),("components",[{"type":"invalid"}]),("version",0),("unexpected",True)]:
    bad=copy.deepcopy(bom);bad[key]=value
    try:s.validate(bad,store)
    except (ValidationError,ValueError):pass
    else:raise AssertionError("accepted invalid BOM: "+key)
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)
    for n in s.PINS:(p/n).write_bytes((directory/n).read_bytes())
    (p/"spdx.schema.json").write_bytes(b"{}")
    try:s.schemas(p)
    except ValueError:pass
    else:raise AssertionError("accepted changed upstream schema")
print("Official schema validation, five invalid BOM fixtures and pinned schema corruption refusal passed")
