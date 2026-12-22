"""Independent release/fixture checks and matched-workload result gate."""
import argparse, hashlib, json, math, pathlib, shutil, subprocess, sys, tarfile
from handoff import CFG, PERF, CLI, checked, digest, unpack, verify_linkage

def unpack_fixture(archive,dest):
    name=CFG["comparison_fixture"]
    checked(archive,CFG["assets"][name])
    if archive.stat().st_size!=CFG["asset_bytes"][name]:raise ValueError("fixture transport size mismatch")
    manifest="comparison-fixture-v1.manifest.json"
    expected={**CFG["comparison_fixture_payloads"],manifest:{"sha256":CFG["comparison_fixture_manifest_sha256"],"size_bytes":None},"SHA256SUMS":{"sha256":None,"size_bytes":None}}
    dest.mkdir()
    seen=set()
    with tarfile.open(archive,"r|gz") as tar:
        for m in tar:
            if m.name not in expected or m.name in seen or not m.isfile() or not 0<m.size<=32*1024**2:
                raise ValueError("unexpected fixture member")
            spec=expected[m.name]
            if spec["size_bytes"] is not None and m.size!=spec["size_bytes"]:raise ValueError("fixture member size mismatch")
            if m.name in (manifest,"SHA256SUMS") and m.size>65536:raise ValueError("fixture metadata oversized")
            with tar.extractfile(m) as inp,(dest/m.name).open("xb") as out:shutil.copyfileobj(inp,out)
            if spec["sha256"]:checked(dest/m.name,spec["sha256"])
            seen.add(m.name)
    if seen!=set(expected):raise ValueError("fixture member set mismatch")
    sums={}
    for row in (dest/"SHA256SUMS").read_text().splitlines():
        h,n=row.split(maxsplit=1);n=n.removeprefix("*")
        if n in sums:raise ValueError("duplicate checksum")
        sums[n]=h
    if sums!={n:v["sha256"] for n,v in expected.items() if n!="SHA256SUMS"}:
        raise ValueError("fixture checksum set mismatch")
    m=json.loads((dest/manifest).read_text())
    if m["fixture_id"]!="expensive-comparison-warm-v1" or m["compatible_workloads"]!=["warm-clone"]:raise ValueError("fixture role mismatch")
    return dest/manifest,dest/"comparison-initramfs-v1.cpio.gz",dest/"comparison-disk-v1.ext4"

def validate_warm_cells(report,cli):
    if report["schema_version"]!=5 or report["run_mode"]!="strict_qualification" or report["workload"]!="warm-clone" or report["isolation_profile"]!="experimental":raise ValueError("wrong matched qualification scope")
    runs=report["runs"]
    if len(runs)!=6 or {(r["mode"],r["clones"]) for r in runs}!={(m,n) for m in ("concurrent","sequential") for n in (1,4,8)}:raise ValueError("missing or duplicate matched cells")
    functional=True; controlled=[]
    for row in runs:
        n=row["clones"]
        exp=row["expensive"];fc=row["firecracker"];cmp=row["comparison"]
        if row["status"]!="PASS" or exp["status"]!="PASS" or fc["status"]!="PASS":
            functional=False;continue
        er=exp["report"];fr=fc["report"]
        if er["worker_binary"]!=str(cli) or er["clone_count"]!=n or er["passed_workers"]!=n or er["failed_workers"]!=0 or fr["clone_count"]!=n or fr["passed_workers"]!=n or fr["failed_workers"]!=0:
            raise ValueError("matched worker denominator mismatch")
        if er["concurrent"]!=(row["mode"]=="concurrent") or fr["concurrent"]!=(row["mode"]=="concurrent") or er.get("controlled_resident_memory") is not None:
            raise ValueError("latency batch contains controlled phase or wrong mode")
        metrics=cmp["metrics"]
        if not isinstance(metrics,dict):raise ValueError("invalid nested comparison.metrics")
        ratio=metrics["pss_ratio_expensive_over_firecracker"]
        if ratio is not None:
            a=metrics["expensive_capacity_memory"];b=metrics["firecracker_capacity_memory"]
            if type(ratio) not in (int,float) or not math.isfinite(ratio) or not 0<ratio or not (a["valid"] and b["valid"] and a["cohort_size"]==b["cohort_size"]==n and all(a[k] and a[k]==b[k] for k in ("phase","scope","methodology"))):
                raise ValueError("unqualified comparative PSS ratio")
        if row["mode"]=="concurrent":
            a=metrics["expensive_capacity_memory"];b=metrics["firecracker_capacity_memory"]
            def valid(x,producer):
                raw=producer.get("controlled_resident_memory")
                if not isinstance(raw,dict):return False
                counts=("expected_worker_count","workers_reached_barrier","workers_captured_while_resident","workers_succeeded","observed_worker_count")
                flags=("supervisor_observed","coordination_succeeded","all_workloads_succeeded","capacity_measurement_valid")
                pss=raw.get("simultaneous_aggregate_pss_kib")
                sup=raw.get("supervisor_pss_kib")
                workers=raw.get("workers_aggregate_pss_kib")
                return (x["source"]=="controlled_resident_memory" and x["valid"] is True
                    and x["cohort_size"]==n and type(pss) is int and pss>0 and x["pss_kib"]==pss
                    and all(type(raw.get(k)) is int and raw[k]==n for k in counts)
                    and all(raw.get(k) is True for k in flags)
                    and raw.get("barrier_timed_out") is False and raw.get("unavailable_worker_count")==0
                    and raw.get("cohort_coverage_ratio")==1 and raw.get("coverage_ratio")==1
                    and type(sup) is int and type(workers) is int and sup>0 and workers>0 and sup+workers==pss
                    and all(isinstance(raw.get(k),str) and raw[k] and raw[k]==x[k] for k in ("phase","scope","methodology")))
            av=valid(a,exp);bv=valid(b,fc)
            if ratio is not None and not(av and bv):raise ValueError("ratio has no qualified producer cohort")
            controlled.append({"clones":n,"expensive_valid":av,"firecracker_valid":bv,"ratio":ratio,"omission_reason":metrics.get("memory_ratio_omitted_reason"),"expensive_descriptor":a,"firecracker_descriptor":b})
    return {"functional_status":"PASS" if functional and report["status"]=="PASS" else "FAIL","controlled_cohorts":controlled,"controlled_memory_status":"VALID_PER_ENGINE" if len(controlled)==3 and all(r["expensive_valid"] and r["firecracker_valid"] for r in controlled) else "INCOMPLETE","competitive_memory_status":"QUALIFIED" if len(controlled)==3 and all(r["ratio"] is not None for r in controlled) else "NOT_QUALIFIED"}

def main():
    p=argparse.ArgumentParser()
    for k in ("inputs","assets","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    a=p.parse_args();inp=a.inputs.resolve();assets=a.assets.resolve();out=a.out.resolve();out.mkdir(parents=True)
    base=pathlib.Path(__file__).resolve().parent
    harness=base/"scripts/bench-warm-comparison.py"
    kernel=assets/"vmlinux";checked(kernel,CFG["benchmark_kernel_sha256"])
    fc=assets/"firecracker"
    if not fc.is_file():raise ValueError("missing pinned Firecracker")
    perf=inp/"matched-perf";unpack(inp/PERF,perf,"performance")
    manifest,initramfs,disk=unpack_fixture(inp/CFG["comparison_fixture"],inp/"comparison-v1")
    report={"qualification_contract_revision":"matched-replay-v2","prior_run_id":51066739430,"engine_commit":CFG["engine_commit"],"source_tree":CFG["source_tree"],"kernel_sha256":digest(kernel),"firecracker_binary_sha256":digest(fc),"results":{},"production_isolation_status":"NOT_QUALIFIED"}
    def save():
        (out/"summary.json").write_text(json.dumps(report,indent=2,allow_nan=False)+"\n")
    def execute(label,argv):
        dest=out/(label+".json")
        with (out/(label+".stdout")).open("w") as stdout,(out/(label+".stderr")).open("w") as stderr:
            try:
                proc=subprocess.run([sys.executable,str(harness),*map(str,argv),"--out",str(dest)],stdout=stdout,stderr=stderr,timeout=1200)
            except subprocess.TimeoutExpired:
                return {"status":"TIMEOUT"},None
        if not dest.exists():return {"status":"NO_REPORT","exit_code":proc.returncode},None
        result=json.loads(dest.read_text())
        return {"status":result.get("status","INVALID"),"exit_code":proc.returncode},result
    for n,target in zip(CLI,("gnu","musl")):
        cli=inp/n;checked(cli,CFG["assets"][n]);verify_linkage(cli,"x86_64-unknown-linux-"+target)
        result,raw=execute("warm-"+target,["--workload","warm-clone","--strict-qualification","--fixture-manifest",manifest,"--kernel",kernel,"--initramfs",initramfs,"--disk",disk,"--expensive-warm-bench",perf/"isolated_warm_clone_bench","--expensive-cli",cli,"--firecracker-bin",fc,"--clones-list","1,4,8","--modes","concurrent,sequential","--timeout-secs","180"])
        if raw and raw.get("status")=="PASS" and result["exit_code"]==0:
            try: result.update(validate_warm_cells(raw,cli))
            except (KeyError,TypeError,ValueError) as exc:result.update(status="INVALID",error=str(exc))
        report["results"]["warm-"+target]=result;save()
    agent=inp/"agent.ext4"
    if agent.is_file():
        # Generated and preflighted on this runner; its exact digest is recorded,
        # not claimed to be an independently reproducible historical disk.
        agent_manifest=out/"coding-agent-fixture.json"
        agent_manifest.write_text(json.dumps({"schema_version":1,"fixture_id":"runner-built-coding-agent-v1","fixture_role":"coding_agent_comparison","compatible_workloads":["coding-agent"],"artifacts":{k:{"filename":v.name,"size_bytes":v.stat().st_size,"sha256":digest(v)} for k,v in (("initramfs",initramfs),("disk",agent))}},indent=2)+"\n")
        result,raw=execute("coding-agent",["--workload","coding-agent","--strict-qualification","--fixture-manifest",agent_manifest,"--kernel",kernel,"--initramfs",initramfs,"--disk",agent,"--expensive-coding-agent-bin",perf/"coding_agent_eval","--firecracker-bin",fc,"--firecracker-coding-agent-script",base/"scripts/run-coding-agent-firecracker-v2.py","--timeout-secs","180"])
        if raw and raw.get("status")=="PASS" and result["exit_code"]==0:
            result["functional_status"]="PASS" if raw["schema_version"]==5 and all(raw[k]["status"]=="PASS" and not raw[k]["validation_errors"] for k in ("expensive","firecracker")) else "FAIL"
        report["results"]["coding-agent"]=result
    else:report["results"]["coding-agent"]={"status":"BLOCKED","reason":"runner fixture unavailable"}
    report["functional_status"]="PASS" if len(report["results"])==3 and all(v["status"]=="PASS" and v.get("functional_status")=="PASS" for v in report["results"].values()) else "INCOMPLETE_OR_FAILED"
    save();print(json.dumps(report,indent=2));return 0 if report["functional_status"]=="PASS" else 1

if __name__=="__main__":raise SystemExit(main())
