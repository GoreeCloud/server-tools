def fixture(exe,*args):
    return {("system","info"):{"os":"Linux","release":"6.12","architecture":"x86_64","logical_cpus":2},
            ("system","memory"):{"MemTotal_bytes":8192,"MemAvailable_bytes":4096,"SwapTotal_bytes":0,"SwapFree_bytes":0}}[args]
