import hashlib,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
import sbom_ci as c
data=b"fixture"
pin=hashlib.sha256(data).hexdigest()
c.verify(data,pin,len(data))
for raw,digest,size in [(data,"0"*64,len(data)),(data,pin,1),(b"",hashlib.sha256(b"").hexdigest(),0),(b"x"*(c.schema.MAX+1),pin,None)]:
    try:c.verify(raw,digest,size)
    except ValueError:pass
    else:raise AssertionError("unverified input accepted")
print("SBOM acquisition digest and size refusal fixtures passed")
