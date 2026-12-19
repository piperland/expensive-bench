"""Paired and position-balanced same-host benchmark of old/current GNU, musl and FC."""
import argparse, concurrent.futures, copy, importlib.util, itertools, json, pathlib, random, statistics, time
from types import SimpleNamespace
from handoff import CFG, CLI, PERF, checked, digest, elf, unpack
spec=importlib.util.spec_from_file_location("legacy_observer",pathlib.Path(__file__).resolve().parents[1]/"bench/run.py")
obs=importlib.util.module_from_spec(spec);spec.loader.exec_module(obs)
TARGETS=("baseline_gnu","candidate_gnu","candidate_musl","firecracker")
METRICS=("ready_ms","result_ms","full_lifecycle_ms","cpu_user_ms","cpu_system_ms","cpu_total_ms","wait4_maxrss_kib")
def orders(targets,cycles,seed):
    rng=random.Random(seed)
    for _ in range(cycles):
        seq=list(targets);rng.shuffle(seq)
        rotations=[seq[i:]+seq[:i] for i in range(len(seq))]
        rng.shuffle(rotations)
        yield from rotations
def paired(samples):
    result={}
    for profile in ("baseline","optimized"):
        by_round={}
        for x in samples:
            if x["profile"]==profile: by_round.setdefault(x["round"],{})[x["target"]]=x
        result[profile]={}
        for candidate in TARGETS[:-1]:
            result[profile][candidate]={}
            for reference in ("firecracker","baseline_gnu","candidate_gnu"):
                if candidate==reference:continue
                pairs=[(b[candidate],b[reference]) for b in by_round.values() if candidate in b and reference in b and b[candidate]["status"]==b[reference]["status"]=="PASS"]
                result[profile][candidate][reference]={"valid_pairs":len(pairs),"median_difference":{k:statistics.median([a[k]-b[k] for a,b in pairs]) for k in METRICS} if pairs else {}}
    return result
def main():
    p=argparse.ArgumentParser();p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--assets",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    inp=a.inputs.resolve();assets=a.assets.resolve();out=a.out.resolve();out.mkdir(parents=True)
    m=unpack(inp/PERF,inp/"perf_manifest_validation","performance")
    bins=dict(zip(TARGETS,(inp/"baseline",inp/CLI[0],inp/CLI[1],assets/"firecracker")))
    for t,n in zip(TARGETS[:3],("baseline",*CLI)):
        checked(bins[t],CFG["baseline_sha256"] if n=="baseline" else CFG["assets"][n]);elf(bins[t])
        if n!="baseline" and bins[t].stat().st_size!=m["cli_variants"][n]["bytes"]:raise ValueError("CLI size mismatch")
    checked(assets/"vmlinux",CFG["benchmark_kernel_sha256"])
    common=SimpleNamespace(native=None,firecracker=bins["firecracker"],expensive=None,kernel=assets/"vmlinux",initramfs=assets/"initramfs.cpio",memory=128,timeout=15)
    def one(t,profile,name,round_id):
        args=copy.copy(common);args.expensive=bins[t] if t!="firecracker" else None
        x=obs.run_one("firecracker" if t=="firecracker" else "expensive",args,profile,out/name)
        x.update(target=t,round=round_id)
        return x
    result={"engine_commit":CFG["engine_commit"],"manifest":m,"inputs":{t:digest(b) for t,b in bins.items()},"kernel_sha256":digest(common.kernel),"initramfs_sha256":digest(common.initramfs),"memory_mib":128,"vcpus":1,"sampling_scope":"launch_pid only; wait4 peak RSS not aggregate memory","warmups":[],"samples":[],"density_batches":[]}
    for pi,profile in enumerate(("baseline","optimized")):
        for t in next(orders(TARGETS,1,100+pi)):
            result["warmups"].append(one(t,profile,f"warmup-{profile}-{t}",-1))
        for i,seq in enumerate(orders(TARGETS,3,137+pi)):
            for t in seq: result["samples"].append(one(t,profile,f"{profile}-{i:02d}-{t}",i))
    for level in (1,2,4,8):
        for i,seq in enumerate(orders(TARGETS,1,137+level)):
            for t in seq:
                start=time.perf_counter_ns()
                with concurrent.futures.ThreadPoolExecutor(max_workers=level) as pool:
                    samples=list(pool.map(lambda j: one(t,"optimized",f"density-{level}-{i}-{t}-{j}",i),range(level)))
                result["density_batches"].append({"target":t,"concurrency":level,"batch":i,"wall_ms":(time.perf_counter_ns()-start)/1e6,"samples":samples,"summary":obs.summarize(samples)})
    result["summary"]={f"{p}/{t}":obs.summarize([s for s in result["samples"] if s["target"]==t and s["profile"]==p]) for p in ("baseline","optimized") for t in TARGETS}
    result["paired"]=paired(result["samples"])
    allrows=result["warmups"]+result["samples"]+[s for b in result["density_batches"] for s in b["samples"]]
    expected=2*4+2*12*4+4*4*(1+2+4+8)
    passed=sum(s["status"]=="PASS" for s in allrows)
    result["qualification"]={"passed":passed,"total":len(allrows),"expected":expected}
    (out/"results.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({"qualification":result["qualification"],"summary":result["summary"]},indent=2))
    return 0 if passed==len(allrows)==expected else 1
if __name__=="__main__":raise SystemExit(main())
