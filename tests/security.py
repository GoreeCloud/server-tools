import json,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
checks=[
 ("address_space_randomization","/proc/sys/kernel/randomize_va_space",2,2),
 ("kernel_pointer_restriction","/proc/sys/kernel/kptr_restrict",2,1),
 ("kernel_log_restriction","/proc/sys/kernel/dmesg_restrict",1,1),
 ("hardlink_protection","/proc/sys/fs/protected_hardlinks",1,1),
 ("symlink_protection","/proc/sys/fs/protected_symlinks",1,1),
]
def observe():
 out={}
 for name,path,mx,mn in checks:
  try:
   with open(path,"rb") as f: raw=f.read(33)
   if len(raw)!=2 or raw[1:]!=b"\n" or not 48<=raw[0]<=48+mx:
    out[name]="unknown"
   else: out[name]="meets_baseline" if raw[0]-48>=mn else "below_baseline"
  except OSError:out[name]="unknown"
 return out
before=observe()
r=subprocess.run([binary,"security","audit"],capture_output=True,text=True,timeout=5)
assert r.returncode==0 and not r.stderr
d=json.loads(r.stdout)
after=observe()
assert d["controls_expected"]==5
assert d["raw_values_included"] is False and d["wardveil_qualified"] is False
assert d["compromise_assessed"] is False and d["remediation_performed"] is False
assert d["scope"]=="selected_local_kernel_controls"
actual={c["id"]:c["state"] for c in d["controls"]}
assert set(actual)==set(before) and len(d["controls"])==5
for k,v in actual.items():
 assert v in {"meets_baseline","below_baseline","unknown"}
 if before[k]==after[k]: assert v==before[k]
assert d["meets_baseline"]==sum(v=="meets_baseline" for v in actual.values())
assert d["below_baseline"]==sum(v=="below_baseline" for v in actual.values())
assert d["unknown"]==sum(v=="unknown" for v in actual.values())
assert d["state"]==("review_required" if d["below_baseline"] else "insufficient_evidence" if d["unknown"] else "selected_controls_meet_baseline")
assert subprocess.run([binary,"security","audit","/etc/shadow"],capture_output=True,timeout=5).returncode==2
assert subprocess.run([binary,"security","apply"],capture_output=True,timeout=5).returncode==2
print("SecureOps independent fixed-control assessment, scope and unsupported mutation tests passed")
