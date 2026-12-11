#!/usr/bin/env python3
"""Validate the committed SBOM using pinned upstream Draft 7 schemas offline."""
import argparse
import hashlib
import importlib.metadata
import json
import pathlib
import sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
UPSTREAM="8a27bfd1be5be0dcb2c208a34d2f4fa0b6d75bd7"
PINS={
    "bom-1.6.schema.json":"efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541",
    "spdx.schema.json":"c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
    "jsf-0.82.schema.json":"8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}
BASE="http://cyclonedx.org/schema/"
MAX=1024*1024

def require(ok,msg):
    if not ok:raise ValueError(msg)

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate JSON key")
        d[k]=v
    return d

def read(path):
    require(path.is_file() and not path.is_symlink(),"missing or unsafe JSON file")
    with path.open("rb") as f:raw=f.read(MAX+1)
    require(0<len(raw)<=MAX,"JSON size cap")
    return raw,json.loads(raw.decode("utf-8"),object_pairs_hook=unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def schemas(directory):
    result={}
    for name,pin in PINS.items():
        raw,s=read(directory/name)
        require(hashlib.sha256(raw).hexdigest()==pin,"upstream schema digest mismatch: "+name)
        require(s.get("$id")==BASE+name and s.get("$schema")=="http://json-schema.org/draft-07/schema#","unexpected schema identity")
        result[BASE+name]=s
    return result

def validate(bom,store):
    from jsonschema import Draft7Validator, RefResolver
    class OfflineResolver(RefResolver):
        def resolve_remote(self,uri):
            raise ValueError("unregistered schema reference")
    for schema in store.values():
        Draft7Validator.check_schema(schema)
    main=store[BASE+"bom-1.6.schema.json"]
    resolver=OfflineResolver.from_schema(main,store=store)
    # JSON Schema Draft 7 structural validation, not optional format annotations.
    Draft7Validator(main,resolver=resolver).validate(bom)
    require(bom.get("bomFormat")=="CycloneDX" and bom.get("specVersion")=="1.6","unexpected SBOM version")

def run(directory):
    raw,bom=read(ROOT/"release/sbom.cdx.json")
    store=schemas(directory)
    validate(bom,store)
    return {"schema":1,"state":"schema_validated","sbom_sha256":hashlib.sha256(raw).hexdigest(),"cyclonedx_version":"1.6","schema_revision":UPSTREAM,"schema_sha256":PINS,"validator":"jsonschema","validator_version":importlib.metadata.version("jsonschema"),"draft":"draft-07","format_annotations_checked":False,"network_resolution":False,"semantic_completeness_verified":False,"candidate_qualified":False}

def main():
    p=argparse.ArgumentParser();p.add_argument("--schema-dir",required=True,type=pathlib.Path);args=p.parse_args()
    try:
        import jsonschema
        report=run(args.schema_dir)
    except ImportError:
        print(json.dumps({"schema":1,"state":"unavailable","candidate_qualified":False}))
        return 2
    except (ValueError,OSError,TypeError,KeyError,RecursionError,jsonschema.exceptions.SchemaError,jsonschema.exceptions.ValidationError,jsonschema.exceptions.RefResolutionError):
        print(json.dumps({"schema":1,"state":"blocked","candidate_qualified":False}))
        return 1
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0
if __name__=="__main__":sys.exit(main())
