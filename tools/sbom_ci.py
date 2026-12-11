#!/usr/bin/env python3
"""Fetch exact reviewed validation inputs and run an isolated schema check."""
import hashlib
import os
import pathlib
import platform
import subprocess
import sys
import tempfile
import urllib.request

import sbom_schema as schema

PACKAGES={
    "pool/main/p/python-jsonschema/python3-jsonschema_4.10.3-2ubuntu1_all.deb":(62912,"109e90bb041b8e1d74bcb18d2d6fd7961fb8a140638743068b17383da25c4575"),
    "pool/main/p/python-attrs/python3-attr_23.2.0-2_all.deb":(48568,"219601ac95dbb78c22e5347704a272dfeee7e2ce38b31f521f50c74647c28bc9"),
    "pool/main/p/pyrsistent/python3-pyrsistent_0.20.0-1build2_amd64.deb":(55814,"feb780a8c0bad95c496f1bb7fa8e140cfb6fdd7ed1a75881a03878cc89425dfc"),
}
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def verify(raw,pin,size=None):
    schema.require(0<len(raw)<=schema.MAX and (size is None or len(raw)==size),"input size mismatch")
    schema.require(hashlib.sha256(raw).hexdigest()==pin,"input SHA-256 mismatch")

def fetch(url,dest,pin,size=None):
    schema.require(url.startswith("https://"),"HTTPS required")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(url,timeout=30) as response:
        schema.require(response.status==200 and response.geturl()==url,"unexpected response")
        raw=response.read(schema.MAX+1)
    verify(raw,pin,size)
    with dest.open("xb") as f:
        f.write(raw)

def run():
    schema.require(platform.system()=="Linux" and platform.machine()=="x86_64","unsupported host")
    schema.require(sys.version_info[:2]==(3,12),"Ubuntu 24.04 system Python 3.12 required")
    with tempfile.TemporaryDirectory(prefix="gc-sbom-ci-") as tmp:
        root=pathlib.Path(tmp)
        schemas=root/"schemas";schemas.mkdir()
        extracted=root/"extracted";extracted.mkdir()
        for name,pin in schema.PINS.items():
            fetch("https://raw.githubusercontent.com/CycloneDX/specification/"+schema.UPSTREAM+"/schema/"+name,schemas/name,pin)
        schema.schemas(schemas)
        # Verify all bytes before invoking the distribution archive reader.
        archives=[]
        for path,(size,pin) in PACKAGES.items():
            dest=root/pathlib.Path(path).name
            fetch("https://archive.ubuntu.com/ubuntu/"+path,dest,pin,size)
            archives.append(dest)
        env={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8","HOME":str(root)}
        for archive in archives:
            subprocess.run(["/usr/bin/dpkg-deb","-x",str(archive),str(extracted)],check=True,env=env,timeout=30)
        env["PYTHONPATH"]=str(extracted/"usr/lib/python3/dist-packages")
        subprocess.run(["/usr/bin/python3","-S","-B","-c",
            "import importlib.metadata as m; assert [m.version(n) for n in ('jsonschema','attrs','pyrsistent')]==['4.10.3','23.2.0','0.20.0']"],
            env=env,cwd=schema.ROOT,check=True,timeout=20)
        for script,args in [("tools/sbom_schema.py",["--schema-dir",str(schemas)]),("tests/sbom_schema.py",[str(schemas)])]:
            subprocess.run(["/usr/bin/python3","-S","-B",script,*args],env=env,cwd=schema.ROOT,check=True,timeout=60)
    print("Pinned isolated SBOM validation and denial fixtures passed")

if __name__=="__main__":
    if sys.argv[1:]!=["--fetch-public-validation-inputs"]:
        sys.exit("Explicit --fetch-public-validation-inputs required")
    try:run()
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        sys.exit("SBOM CI check blocked: "+type(exc).__name__)
