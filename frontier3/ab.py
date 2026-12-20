"""Balanced same-host frontier III: prior checkpoints, both libcs, Firecracker, and controlled ablations."""
import argparse, concurrent.futures, copy, importlib.util, json, pathlib, random, statistics, time, subprocess
from types import SimpleNamespace
from handoff import CFG, CLI, PERF, checked, digest, verify_linkage, unpack
spec=importlib.util.spec_from_file_location("legacy_observer",pathlib.Path(__file__).resolve().parents[1]/"bench/run.py")
obs=importlib.util.module_from_spec(spec);spec.loader.exec_module(obs)
TARGETS=("baseline_gnu","previous_gnu","candidate_gnu","candidate_musl","firecracker")
DENSITY=("baseline_gnu","candidate_gnu","candidate_musl","firecracker")
PROFILES=("baseline","optimized")
CANDIDATES=("candidate_gnu","candidate_musl")
# The guest acpi=off case changes BOTH guest policy and host table emission by design.
MODES={"default":("on","on",False),"cpuid_off":("on","off",False),
       "acpi_off_guest_off":("off","on",True),"acpi_missing_negative_control":("off","on",False)}
ABLATIONS=tuple(t+"/"+m for t in CANDIDATES for m in MODES)
METRICS=("ready_ms","result_ms","full_lifecycle_ms","cpu_user_ms","cpu_system_ms","cpu_total_ms","wait4_maxrss_kib")
EXPECTED=2*5+2*10*5+4*4*(1+2+4+8)+8+8*8

def orders(targets,cycles,seed):
    rng=random.Random(seed)
    for _ in range(cycles):
        seq=list(targets);rng.shuffle(seq)
        rotations=[seq[i:]+seq[:i] for i in range(len(seq))]
        rng.shuffle(rotations)
        yield from rotations

def paired(samples,targets=TARGETS,profiles=PROFILES):
    result={}
    for profile in profiles:
        by_round={}
        for x in samples:
            if x["profile"]==profile:
                b=by_round.setdefault(x["round"],{})
                if x["target"] in b:raise ValueError("duplicate comparison round cell")
                b[x["target"]]=x
        result[profile]={}
        for candidate in targets:
            result[profile][candidate]={}
            for reference in targets:
                if candidate==reference:continue
                pairs=[(b[candidate],b[reference]) for b in by_round.values() if candidate in b and reference in b and b[candidate]["status"]==b[reference]["status"]=="PASS"]
                result[profile][candidate][reference]={"valid_pairs":len(pairs),"median_difference":{k:statistics.median([a[k]-b[k] for a,b in pairs]) for k in METRICS} if pairs else {}}
    return result

def settings(target,profile,mode="default"):
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"}
    cmdline=obs.PROFILES[profile]
    if target in CANDIDATES:
        acpi,cpuid,guest_off=MODES[mode]
        env.update(EXPENSIVE_ACPI=acpi,EXPENSIVE_CPUID_FILTER=cpuid)
        if guest_off:cmdline+=" acpi=off"
    elif mode!="default":raise ValueError("ablation requires candidate")
    return env,cmdline

def supervised_ok(report,exit_code):
    vm=report.get("vm_report") if isinstance(report,dict) else None
    return (isinstance(report,dict) and exit_code==0 and report.get("outcome")=="normal_completion" and report.get("worker_exit_code")==0 and report.get("reaped") is True
            and report.get("stdout_truncated") is False and report.get("stderr_truncated") is False
            and isinstance(vm,dict) and vm.get("qualification")=="qualified" and vm.get("termination")=="orderly_shutdown")

def main():
    p=argparse.ArgumentParser();p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--assets",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    inp=a.inputs.resolve();assets=a.assets.resolve();out=a.out.resolve();out.mkdir(parents=True)
    m=unpack(inp/PERF,inp/"perf_manifest_validation","performance")
    bins=dict(zip(TARGETS,(inp/"baseline",inp/"previous",inp/CLI[0],inp/CLI[1],assets/"firecracker")))
    for t,n,h in zip(TARGETS[:4],("baseline","previous",*CLI),(CFG["baseline_sha256"],CFG["previous_sha256"],*(CFG["assets"][n] for n in CLI))):
        checked(bins[t],h)
        verify_linkage(bins[t],"x86_64-unknown-linux-musl" if t=="candidate_musl" else "x86_64-unknown-linux-gnu")
        if n in CLI and bins[t].stat().st_size!=CFG["cli_bytes"][n]:raise ValueError("CLI size mismatch")
    checked(assets/"vmlinux",CFG["benchmark_kernel_sha256"])
    common=SimpleNamespace(native=None,firecracker=bins["firecracker"],expensive=None,kernel=assets/"vmlinux",initramfs=assets/"initramfs.cpio",memory=128,timeout=15)
    def one(t,profile,name,round_id,mode="default",label=None):
        args=copy.copy(common);args.expensive=bins[t] if t!="firecracker" else None
        args.env,args.cmdline=settings(t,profile,mode)
        x=obs.run_one("firecracker" if t=="firecracker" else "expensive",args,profile,out/name)
        x.update(target=label or t,engine_target=t,round=round_id,mode=mode,configured_env={k:v for k,v in args.env.items() if k.startswith("EXPENSIVE_")},configured_cmdline=args.cmdline)
        return x
    result={"engine_commit":CFG["engine_commit"],"manifest":m,"inputs":{t:digest(b) for t,b in bins.items()},"kernel_sha256":digest(common.kernel),"initramfs_sha256":digest(common.initramfs),"memory_mib":128,"vcpus":1,"sampling_scope":"launch_pid only; wait4 peak RSS not aggregate memory","supervised_smokes":{},"warmups":[],"samples":[],"density_batches":[],"ablation_warmups":[],"ablation_samples":[]}
    def save():
        result["summary"]={f"{p}/{t}":obs.summarize([s for s in result["samples"] if s["target"]==t and s["profile"]==p]) for p in PROFILES for t in TARGETS}
        result["paired"]=paired(result["samples"])
        result["ablation_summary"]={t:obs.summarize([s for s in result["ablation_samples"] if s["target"]==t]) for t in ABLATIONS}
        result["ablation_paired"]=paired(result["ablation_samples"],ABLATIONS,("optimized",))
        allrows=result["warmups"]+result["samples"]+[s for b in result["density_batches"] for s in b["samples"]]+result["ablation_warmups"]+result["ablation_samples"]
        passed=sum(s["status"]=="PASS" for s in allrows)
        result["qualification"]={"passed":passed,"total":len(allrows),"expected":EXPECTED,"not_run":EXPECTED-len(allrows),"status":"PASS" if passed==len(allrows)==EXPECTED and len(result["supervised_smokes"])==2 and all(r["status"]=="PASS" for r in result["supervised_smokes"].values()) else "FAIL"}
        tmp=out/"results.json.tmp";tmp.write_text(json.dumps(result,indent=2)+"\n");tmp.replace(out/"results.json")
    # Separate supervised release path is a correctness gate, not a timed comparison.
    for t in CANDIDATES:
        args=copy.copy(common);args.expensive=bins[t]
        args.env,args.cmdline=settings(t,"optimized")
        cmd=obs.command("expensive",args,"optimized",out)+["--supervised","--isolation-profile","experimental","--json"]
        log=out/(t+"-supervised.json");err=out/(t+"-supervised.stderr")
        row={"command":cmd,"status":"FAIL"}
        try:
            p=subprocess.run(cmd,env=args.env,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
            log.write_bytes(p.stdout);err.write_bytes(p.stderr)
            row["exit_code"]=p.returncode
            report=json.loads(p.stdout)
            if supervised_ok(report,p.returncode):row["status"]="PASS"
            else:row["error"]="supervised report not qualified and reaped"
        except (OSError,subprocess.TimeoutExpired,ValueError,TypeError) as e:
            row["error"]=str(e)
        result["supervised_smokes"][t]=row
        save()
    if any(r["status"]!="PASS" for r in result["supervised_smokes"].values()):
        print(json.dumps({"qualification":result["qualification"],"supervised_smokes":result["supervised_smokes"],"reason":"supervised smoke failed; timed comparison not run"},indent=2));return 1

    for pi,profile in enumerate(PROFILES):
        for t in next(orders(TARGETS,1,100+pi)):
            result["warmups"].append(one(t,profile,f"warmup-{profile}-{t}",-1))
    save()
    if any(s["status"]!="PASS" for s in result["warmups"]):
        print(json.dumps({"qualification":result["qualification"],"reason":"warmup failed; remaining comparison not run"},indent=2));return 1
    for pi,profile in enumerate(PROFILES):
        for i,seq in enumerate(orders(TARGETS,2,137+pi)):
            for t in seq:result["samples"].append(one(t,profile,f"{profile}-{i:02d}-{t}",i))
            save()
    for level in (1,2,4,8):
        for i,seq in enumerate(orders(DENSITY,1,137+level)):
            for t in seq:
                start=time.perf_counter_ns()
                with concurrent.futures.ThreadPoolExecutor(max_workers=level) as pool:
                    samples=list(pool.map(lambda j:one(t,"optimized",f"density-{level}-{i}-{t}-{j}",i),range(level)))
                result["density_batches"].append({"target":t,"concurrency":level,"batch":i,"wall_ms":(time.perf_counter_ns()-start)/1e6,"samples":samples,"summary":obs.summarize(samples)})
            save()
    def ablate(label,name,r):
        t,mode=label.split("/")
        return one(t,"optimized",name+"-"+label.replace("/","-"),r,mode=mode,label=label)
    for label in next(orders(ABLATIONS,1,771)):
        result["ablation_warmups"].append(ablate(label,"ablation-warmup",-1))
    save()
    if any(s["status"]!="PASS" for s in result["ablation_warmups"]):
        print(json.dumps({"qualification":result["qualification"],"reason":"ablation warmup failed; remaining ablation not run"},indent=2));return 1
    for i,seq in enumerate(orders(ABLATIONS,1,772)):
        for label in seq:result["ablation_samples"].append(ablate(label,f"ablation-{i:02d}",i))
        save()
    print(json.dumps({"qualification":result["qualification"],"summary":result["summary"],"ablation_summary":result["ablation_summary"]},indent=2))
    return 0 if result["qualification"]["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())

