import json, pathlib, subprocess, sys, os
bin=str(pathlib.Path(sys.argv[1]).resolve())
def run(*args):
 r=subprocess.run([bin,*args],capture_output=True,text=True,timeout=5,env={"PATH":"/nonexistent","LC_ALL":"C"})
 assert r.returncode==0,(args,r.returncode,r.stdout,r.stderr)
 return json.loads(r.stdout)
m=run("resource","memory")
p={l.split(":")[0]:int(l.split()[1]) for l in pathlib.Path("/proc/meminfo").read_text().splitlines() if l.startswith(("MemTotal:","SwapTotal:"))}
assert m["memory_total_kib"]==p["MemTotal"] and m["swap_total_kib"]==p["SwapTotal"]
assert m["memory_used_total_minus_available_kib"]+m["memory_available_kib"]==m["memory_total_kib"]
assert not m["external_command_used"]
def stat():
 return {k:int(v) for l in pathlib.Path("/proc/stat").read_text().splitlines() if l.startswith(("processes ","ctxt ")) for k,v in [l.split()]}
before=stat();p=run("process","summary");after=stat()
assert before["processes"]<=p["forks_since_boot"]<=after["processes"]
assert before["ctxt"]<=p["context_switches_since_boot"]<=after["ctxt"]
assert not p["process_identity_included"] and not p["external_command_used"]
s=run("network","sockets")
for k in ["tcp4_inuse","udp4_inuse"]:assert s[k]>=0
for k in ["tcp6_inuse","udp6_inuse"]:assert s[k] is None or s[k]>=0
assert not s["addresses_included"] and not s["external_command_used"]
matrix=run("tool","matrix")
assert not matrix["drop_in_compatible"] and not matrix["legacy_removal_authorized"]
registry={c["command"] for c in run("capability","list")["capabilities"]}
assert all(r["command"] in registry for r in matrix["replacements"])
assert len(matrix["replacements"])==15
assert next(r for r in matrix["replacements"] if r["legacy"]=="sha256sum")["coverage"]=="native_selected_workflow"
print("Native replacements: no PATH dependency, live memory/counter checks, socket schema and replacement matrix passed")

assert next(r for r in matrix["replacements"] if r["legacy"]=="dpkg-query")["command"]=="update native"
