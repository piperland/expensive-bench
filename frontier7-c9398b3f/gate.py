"""Frontier VII experimental KVM qualification and warm restore benchmark, fixed trusted commands."""
import argparse, importlib.util, json, pathlib, sys,tempfile,resource
from cost import validate_cost
from warm import LEVELS,REPS,validate_warm
from handoff import CFG,QUAL,QUAL_MUSL,PERF,COUNTS,NAMES,CLI,checked,digest,unpack,verify_linkage
root=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"bench"))
from qualify import run_suite
spec=importlib.util.spec_from_file_location("performance_runner",root/"perf/run.py")
perf=importlib.util.module_from_spec(spec);spec.loader.exec_module(perf)
def run(a):
    inputs=a.inputs.resolve();out=a.out.resolve();out.mkdir(parents=True)
    checked(inputs/"vmlinux",CFG["qualification_kernel_sha256"])
    checked(inputs/QUAL,CFG["assets"][QUAL]);checked(inputs/QUAL_MUSL,CFG["assets"][QUAL_MUSL]);checked(inputs/PERF,CFG["assets"][PERF])
    original_validator=perf.validate_output
    perf.validate_output=lambda name,output: validate_cost(output) if name=="memfd_ingest_bench" else original_validator(name,output)
    report={"engine_commit":CFG["engine_commit"],"kernel_sha256":CFG["qualification_kernel_sha256"],"qualification_archive_sha256":{"gnu":CFG["assets"][QUAL],"musl":CFG["assets"][QUAL_MUSL]},"performance_archive_sha256":CFG["assets"][PERF],"suite_results":{},"benchmarks":{},"warm_process_experiments":{},"production_isolation_status":"NOT_QUALIFIED","matched_firecracker_warm_status":"SEPARATE_MATCHED_JOB_REQUIRED","matched_firecracker_agent_status":"NOT_RUN","core_hardware_scope":"experimental KVM and isolated warm restore; NOT commercial or production acceptance","qualified_baseline":CFG["parent_baseline"],"source_tree":CFG["source_tree"],"performance_target":"x86_64-unknown-linux-gnu"}
    def save():
        (out/"qualification.json").write_text(json.dumps(report,indent=2)+"\n")
    with tempfile.TemporaryDirectory(prefix="expensive-frontier-") as td:
        base=pathlib.Path(td);q=base/"q";p=base/"p"
        report["qualification_manifest"]={"gnu":unpack(inputs/QUAL,q,"qualification"),"musl":unpack(inputs/QUAL_MUSL,base/"q-musl","qualification-musl")}
        report["performance_manifest"]=unpack(inputs/PERF,p,"performance")
        if a.agent_disk:
            disk=a.agent_disk.resolve()
            report["agent_disk_sha256"]=digest(disk)
            if report["agent_disk_sha256"]==digest(q/"disk.ext4"):raise ValueError("agent fixture is ordinary test disk")
        else: disk=None
        common={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"}
        vm={"EXPENSIVE_TEST_KERNEL":str(inputs/"vmlinux"),"EXPENSIVE_TEST_INITRAMFS":str(q/"initramfs.cpio.gz")}
        for target,fixture in (("gnu",q),("musl",base/"q-musl")):
            suite_work=base/("suite-"+target);suite_work.mkdir()
            log_dir=out/target;log_dir.mkdir()
            for n,count in COUNTS.items():
                env={**common,"EXPENSIVE_TEST_KERNEL":str(inputs/"vmlinux"),"EXPENSIVE_TEST_INITRAMFS":str(fixture/"initramfs.cpio.gz"),"TMPDIR":str(suite_work),"HOME":str(suite_work),"EXPENSIVE_TEST_DISK":str(fixture/"disk.ext4")}
                report["suite_results"][target+"/"+n]=run_suite(fixture/n,count,env,log_dir/(n+".log"))
                save()
        for n in NAMES:
            if n=="isolated_warm_clone_bench":continue
            if n=="coding_agent_eval" and disk is None:
                report["benchmarks"][n]={"status":"NOT_RUN","reason":"fixture build failed or omitted"};save();continue
            work=base/n;work.mkdir();env={**common,"TMPDIR":str(work),"HOME":str(work)}
            if n=="memfd_ingest_bench":env.update({"EXPENSIVE_INGEST_SIZES_MIB":"128,256,512,1024","EXPENSIVE_INGEST_RUNS":"3"})
            if n in ("snapshot_bench","coding_agent_eval"):
                env.update(vm)
                env.update({"EXPENSIVE_TEST_DISK":str(q/"disk.ext4")} if n=="snapshot_bench" else {"EXPENSIVE_AGENT_DISK":str(disk)})
            r=perf.run_program(p/n,env,work,out,max(180,perf.LIMIT_SECONDS[n]) if n=="memfd_ingest_bench" else perf.LIMIT_SECONDS[n])
            if n=="snapshot_bench" and r["status"]=="PASS":
                try:
                    for v in (1,2):
                        row=r["observations"][f"vcpu_{v}"]
                        ingest=row["sealed_memfd_ingest_ms"]
                        if not perf.positive(ingest) or not all(perf.positive(c[k]) for c in row["clones"] for k in ("restore_ms","first_cmd_ms","http_ready_ms")):raise ValueError("invalid warm-path observations")
                except (KeyError,ValueError,TypeError) as e:r.update(status="FAIL",error="warm-path validation: "+str(e))
            report["benchmarks"][n]=r;save()
        # Use exact attached release binaries; the TL's CLI-style invocation is not the actual benchmark contract.
        original_validate=perf.validate_output
        for n,t in zip(CLI,("x86_64-unknown-linux-gnu","x86_64-unknown-linux-musl")):
            checked(inputs/n,CFG["assets"][n]);verify_linkage(inputs/n,t)
            if (inputs/n).stat().st_size!=CFG["cli_bytes"][n]:raise ValueError("CLI size mismatch")
        disk_digest=digest(q/"disk.ext4")
        for concurrent in (True,False):
          for level in LEVELS:
            for rep in range(REPS):
                for target,n in (("gnu",CLI[0]),("musl",CLI[1])) if rep%2==0 else (("musl",CLI[1]),("gnu",CLI[0])):
                    mode="concurrent" if concurrent else "sequential";key=f"{mode}/{target}/n{level}/r{rep}"; work=base/f"warm-{mode}-{target}-{level}-{rep}";work.mkdir()
                    log=out/f"warm-{mode}-{target}-{level}-{rep}";log.mkdir()
                    env={**common,**vm,"TMPDIR":str(work),"HOME":str(work),"EXPENSIVE_TEST_DISK":str(q/"disk.ext4"),"EXPENSIVE_CLI_BIN":str(inputs/n),"EXPENSIVE_ISOLATED_CLONES":str(level),"EXPENSIVE_ISOLATION_PROFILE":"experimental","EXPENSIVE_ISOLATED_CONCURRENT":"1" if concurrent else "0","EXPENSIVE_RESIDENT_MEMORY_PHASE":"0"}
                    perf.validate_output=lambda name,output: validate_warm(json.loads(output),level,inputs/n,concurrent) if name=="isolated_warm_clone_bench" else original_validate(name,output)
                    before=resource.getrusage(resource.RUSAGE_CHILDREN)
                    r=perf.run_program(p/"isolated_warm_clone_bench",env,work,log,120)
                    after=resource.getrusage(resource.RUSAGE_CHILDREN)
                    total_ms=1000*((after.ru_utime-before.ru_utime)+(after.ru_stime-before.ru_stime))
                    r["observed_reaped_tree_cpu_ms"]=total_ms
                    r["observed_cpu_scope"]="whole experiment including base boot, template creation/ingestion and reaped descendants"
                    if digest(q/"disk.ext4")!=disk_digest:r.update(status="FAIL",error="base disk changed")
                    if r["status"]=="PASS":r["observed_reaped_tree_cpu_ms_per_completed_workload"]=total_ms/level
                    report["warm_process_experiments"][key]=r;save()
        perf.validate_output=original_validate
    warm=report["warm_process_experiments"]
    report["benchmarks"]["isolated_warm_clone_bench"]={"status":"PASS" if len(warm)==4*len(LEVELS)*REPS and all(r["status"]=="PASS" for r in warm.values()) else "FAIL","expected_batches":4*len(LEVELS)*REPS,"passed_batches":sum(r["status"]=="PASS" for r in warm.values()),"scope":"experimental trusted fixture only","expected_workers":4*REPS*sum(LEVELS),"completed_workers_in_passed_batches":sum(r["observations"]["passed_workers"] for r in warm.values() if r["status"]=="PASS")}
    report["status"]="PASS" if len(report["suite_results"])==6 and all(r["status"]=="PASS" for r in report["suite_results"].values()) and all(report["benchmarks"].get(n,{}).get("status")=="PASS" for n in NAMES) else "FAIL"
    report["sampled_memory_qualification_status"]="DIAGNOSTIC_ONLY_SEPARATE_CONTROLLED_COHORT_REQUIRED"
    report["full_performance_suite_status"]="PASS_FUNCTIONAL_SCOPE" if all(report["benchmarks"].get(n,{}).get("status")=="PASS" for n in NAMES) else "FAIL_OR_NOT_RUN"
    save()
    print(json.dumps({"status":report["status"],"sampled_memory_qualification_status":report["sampled_memory_qualification_status"],"matched_firecracker_warm_status":report["matched_firecracker_warm_status"],"full_performance_suite_status":report["full_performance_suite_status"],"production_isolation_status":report["production_isolation_status"],"suite_results":report["suite_results"],"benchmarks":{n:r["status"] for n,r in report["benchmarks"].items()},"warm_process_experiments":{k:r["status"] for k,r in warm.items()}},indent=2))
    return 0 if report["status"]=="PASS" else 1
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--agent-disk",type=pathlib.Path);raise SystemExit(run(p.parse_args()))
