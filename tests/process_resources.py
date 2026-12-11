import json,os,pathlib,subprocess,sys
binary=str(pathlib.Path(sys.argv[1]).resolve())
def run(*args):
    return subprocess.run([binary,*args],capture_output=True,text=True,timeout=15,env={"PATH":"/nonexistent","LC_ALL":"C"})
# A private owned child touches 8 MiB of anonymous memory, then waits.
child=subprocess.Popen([sys.executable,"-c","import time; b=bytearray(8*1024*1024); b[::4096]=b'x'*(len(b)//4096); print('ready',flush=True); time.sleep(20)"],stdout=subprocess.PIPE,text=True)
try:
    assert child.stdout.readline()=="ready\n"
    tail=pathlib.Path(f"/proc/{child.pid}/stat").read_bytes().rsplit(b") ",1)[1].split()
    rss=int(tail[21]);virtual=int(tail[20])
    assert rss>0 and virtual>=8*1024*1024
    r=run("process","resources")
    assert r.returncode==0,(r.returncode,r.stdout,r.stderr)
    d=json.loads(r.stdout)
    assert 500<=d["scan_start_interval_ms"]<=5000
    for scope in ("first","second"):
        assert 0<d[scope+"_visible"]<=4096
        assert d[scope+"_visible"]==d[scope+"_observed"]+d[scope+"_unavailable"]
        assert d[scope+"_observed"]==d["matched_pid_start_ticks"]+d[scope+"_unmatched"]
    assert d["matched_pid_start_ticks"]==d["comparable_cpu_entries"]+d["regressed_cpu_entries"]
    assert d["comparable_cpu_entries"]>0 and d["cpu_ticks_delta"]>=0
    assert d["second_rss_pages_sum"]>=rss and d["second_virtual_bytes_sum"]>=virtual
    assert d["clock_ticks_per_second"]==os.sysconf("SC_CLK_TCK")
    assert d["page_size_bytes"]==os.sysconf("SC_PAGE_SIZE")
    ticks=d["cpu_ticks_delta"]; hz=d["clock_ticks_per_second"]
    assert d["comparable_cpu_time_ns"]==ticks*1_000_000_000//hz
    assert d["one_core_equivalent_bp_estimate"]==ticks*10_000_000//(hz*d["scan_start_interval_ms"])
    assert d["second_rss_bytes_sum"]==d["second_rss_pages_sum"]*d["page_size_bytes"]
    assert d["cpu_estimate_uses_scan_start_interval"] and not d["whole_host_cpu_utilization_verified"]
    assert d["shared_memory_may_double_count"] and d["rss_approximate"]
    for field in ("atomic_snapshot","complete_host_visibility_verified","process_identity_authenticated","process_identifiers_included","command_lines_read","environment_read","external_command_used"):
        assert d[field] is False
    assert run("process","resources","/tmp").returncode==2
    print("Process resource aggregate invariants and owned memory fixture passed")
finally:
    child.terminate();child.wait(timeout=5)
