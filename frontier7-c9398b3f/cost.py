"""Validate the candidate's measured ingest and full-stream verification cost model."""
import json, math, re

def positive(x):
    return type(x) in (int,float) and math.isfinite(x) and x>0

def validate_cost(output):
    sizes=(128,256,512,1024)
    ingest=re.compile(r"ingest (\d+)MiB: bytes=(\d+) runs=(\d+) p50_ms=([\d.]+) throughput_mib_s=([\d.]+) samples=(\[.*\])")
    verify=re.compile(r"pread_verify (\d+)MiB conc=(\d+): wall_ms=([\d.]+) worker_p50_ms=([\d.]+) worker_max_ms=([\d.]+) total_cpu_ms=([\d.]+) cpu_ms_per_worker=([\d.]+) vm_hwm_kib=(\d+)")
    rows={}
    for line in output.splitlines():
        m=ingest.fullmatch(line)
        if m:
            size,n,runs=map(int,m.group(1,2,3))
            p50,rate=map(float,m.group(4,5))
            samples=json.loads(m[6])
            if size not in sizes or (size,0) in rows or n!=size*1024**2 or runs!=3 or len(samples)!=3 or not all(positive(x) for x in [p50,rate,*samples]) or abs(sorted(samples)[1]-p50)>0.02:
                raise ValueError("invalid ingest row")
            rows[size,0]={"size_mib":size,"runs":runs,"p50_ms":p50,"throughput_mib_s":rate,"samples_ms":samples}
            continue
        m=verify.fullmatch(line)
        if not m:raise ValueError("unknown cost-model output")
        size,conc=map(int,m.group(1,2))
        wall,median,maximum,cpu,per=map(float,m.group(3,4,5,6,7))
        hwm=int(m[8])
        if size not in sizes or conc not in (1,4,8) or (size,conc) in rows or not all(positive(x) for x in (wall,median,maximum,cpu,per,hwm)) or median>maximum or maximum>wall+0.02 or abs(cpu/conc-per)>0.02:
            raise ValueError("invalid verification row")
        rows[size,conc]={"size_mib":size,"concurrency":conc,"wall_ms":wall,"worker_p50_ms":median,"worker_max_ms":maximum,"total_cpu_ms":cpu,"cpu_ms_per_worker":per,"vm_hwm_kib":hwm}
    if set(rows)!={(s,c) for s in sizes for c in (0,1,4,8)}:raise ValueError("incomplete cost matrix")
    return [rows[key] for key in sorted(rows)]
