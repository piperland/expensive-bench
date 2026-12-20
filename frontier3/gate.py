"""Frontier III scoped KVM qualification and warm restore benchmark, fixed trusted commands."""
import argparse, importlib.util, json, pathlib, sys,tempfile
from handoff import CFG,QUAL,QUAL_MUSL,PERF,COUNTS,NAMES,checked,digest,unpack
root=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"bench"))
from qualify import run_suite
spec=importlib.util.spec_from_file_location("performance_runner",root/"perf/run.py")
perf=importlib.util.module_from_spec(spec);spec.loader.exec_module(perf)
def run(a):
    inputs=a.inputs.resolve();out=a.out.resolve();out.mkdir(parents=True)
    checked(inputs/"vmlinux",CFG["qualification_kernel_sha256"])
    checked(inputs/QUAL,CFG["assets"][QUAL]);checked(inputs/QUAL_MUSL,CFG["assets"][QUAL_MUSL]);checked(inputs/PERF,CFG["assets"][PERF])
    report={"engine_commit":CFG["engine_commit"],"kernel_sha256":CFG["qualification_kernel_sha256"],"qualification_archive_sha256":{"gnu":CFG["assets"][QUAL],"musl":CFG["assets"][QUAL_MUSL]},"performance_archive_sha256":CFG["assets"][PERF],"suite_results":{},"benchmarks":{"sha256_bench":{"status":"NOT_PROVIDED","reason":"omitted from the supplied d0651929 archive; not part of scoped corrective gate"}},"performance_target":"x86_64-unknown-linux-gnu"}
    def save():
        (out/"qualification.json").write_text(json.dumps(report,indent=2)+"\n")
    with tempfile.TemporaryDirectory(prefix="expensive-frontier-") as td:
        base=pathlib.Path(td);q=base/"q";p=base/"p"
        report["qualification_manifest"]={"gnu":unpack(inputs/QUAL,q,"qualification"),"musl":unpack(inputs/QUAL_MUSL,base/"q-musl","qualification-musl")}
        report["performance_manifest"]=unpack(inputs/PERF,p,"performance")
        if a.agent_disk:
            disk=a.agent_disk.resolve()
            report["agent_disk_sha256"]=digest(disk)
            if report["agent_disk_sha256"]==digest(q/"guest-disk.ext4"):raise ValueError("agent fixture is ordinary test disk")
        else: disk=None
        common={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"}
        vm={"EXPENSIVE_TEST_KERNEL":str(inputs/"vmlinux"),"EXPENSIVE_TEST_INITRAMFS":str(q/"guest-initramfs.cpio.gz")}
        for target,fixture in (("gnu",q),("musl",base/"q-musl")):
            suite_work=base/("suite-"+target);suite_work.mkdir()
            log_dir=out/target;log_dir.mkdir()
            for n,count in COUNTS.items():
                env={**common,"EXPENSIVE_TEST_KERNEL":str(inputs/"vmlinux"),"EXPENSIVE_TEST_INITRAMFS":str(fixture/"guest-initramfs.cpio.gz"),"TMPDIR":str(suite_work),"HOME":str(suite_work),"EXPENSIVE_TEST_DISK":str(fixture/"guest-disk.ext4")}
                report["suite_results"][target+"/"+n]=run_suite(fixture/n,count,env,log_dir/(n+".log"))
                save()
        for n in NAMES:
            if n=="coding_agent_eval" and disk is None:
                report["benchmarks"][n]={"status":"NOT_RUN","reason":"fixture build failed or omitted"};save();continue
            work=base/n;work.mkdir();env={**common,"TMPDIR":str(work),"HOME":str(work)}
            if n in ("snapshot_bench","coding_agent_eval"):
                env.update(vm)
                env.update({"EXPENSIVE_TEST_DISK":str(q/"guest-disk.ext4")} if n=="snapshot_bench" else {"EXPENSIVE_AGENT_DISK":str(disk)})
            r=perf.run_program(p/n,env,work,out,perf.LIMIT_SECONDS[n])
            if n=="snapshot_bench" and r["status"]=="PASS":
                try:
                    for v in (1,2):
                        row=r["observations"][f"vcpu_{v}"]
                        ingest=row["sealed_memfd_ingest_ms"]
                        if not perf.positive(ingest) or not all(perf.positive(c[k]) for c in row["clones"] for k in ("restore_ms","first_cmd_ms","http_ready_ms")):raise ValueError("invalid warm-path observations")
                except (KeyError,ValueError,TypeError) as e:r.update(status="FAIL",error="warm-path validation: "+str(e))
            report["benchmarks"][n]=r;save()
    report["status"]="PASS" if len(report["suite_results"])==6 and all(r["status"]=="PASS" for r in report["suite_results"].values()) and all(report["benchmarks"].get(n,{}).get("status")=="PASS" for n in NAMES) else "FAIL"
    report["full_performance_suite_status"]="INCOMPLETE_SHA256_NOT_PROVIDED"
    save()
    print(json.dumps({"status":report["status"],"full_performance_suite_status":report["full_performance_suite_status"],"suite_results":report["suite_results"],"benchmarks":{n:r["status"] for n,r in report["benchmarks"].items()}},indent=2))
    return 0 if report["status"]=="PASS" else 1
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--inputs",type=pathlib.Path,required=True);p.add_argument("--out",type=pathlib.Path,required=True);p.add_argument("--agent-disk",type=pathlib.Path);raise SystemExit(run(p.parse_args()))


