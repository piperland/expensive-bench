"""Coding-agent-only qualification, preserving previously accepted warm results."""
import argparse,json,pathlib,subprocess,sys
from handoff import CFG,PERF,checked,digest,unpack
from matched_v2 import unpack_fixture

def validate_coding(raw):
    if raw["schema_version"]!=5 or raw["workload"]!="coding-agent" or raw["status"]!="PASS":
        return False
    if not all(raw[k]["status"]=="PASS" and not raw[k]["validation_errors"] for k in ("expensive","firecracker")):
        return False
    expected=["extract_repo","compile_and_initial_test","edit_recompile_verify","restored_first_cmd","followup_verify"]
    for k in ("expensive","firecracker"):
        r=raw[k]["report"]
        if r["host_disk_persisted"] is not True or r["memory_mib"]!=256 or r["vcpus"]!=1 or [s["step"] for s in r["steps"]]!=expected or not all(s["ok"] is True for s in r["steps"]):
            return False
    fc=raw["firecracker"]["report"]
    t=fc["fixture_preflight"]
    if (fc["guest_path"]!="/usr/bin:/bin" or fc["fixture_preflight_ok"] is not True or t["exit_code"]!=0
        or not all(x in t["output_lines"] for x in ("AGENT_PATH=/usr/bin:/bin","AGENT_LD=/usr/bin/ld","AGENT_TOOLCHAIN_LINK_OK"))):
        return False
    if not all(type(s["exit_code"]) is int and s["exit_code"]==0 for s in fc["steps"]):
        return False
    check=fc["host_disk_verification"]
    return check["exit_code"]==0 and check["stdout"].strip()=="AGENT_PERSIST_MARKER_OK"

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
    report={"qualification_contract_revision":"coding-agent-toolchain-v3","accepted_prior_warm_run_id":51071935856,"accepted_prior_warm_artifact_sha256":"6b75dd3311cfc4b8c5972fb26709e3094a8c18db4d70ddc45d44b6a64919ecd5","engine_commit":CFG["engine_commit"],"source_tree":CFG["source_tree"],"kernel_sha256":digest(kernel),"firecracker_binary_sha256":digest(fc),"results":{},"production_isolation_status":"NOT_QUALIFIED"}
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
    agent=inp/"agent.ext4"
    if agent.is_file():
        # Generated and preflighted on this runner; its exact digest is recorded,
        # not claimed to be an independently reproducible historical disk.
        agent_manifest=out/"coding-agent-fixture.json"
        agent_manifest.write_text(json.dumps({"schema_version":1,"fixture_id":"runner-built-coding-agent-v1","fixture_role":"coding_agent_comparison","compatible_workloads":["coding-agent"],"artifacts":{k:{"filename":v.name,"size_bytes":v.stat().st_size,"sha256":digest(v)} for k,v in (("initramfs",initramfs),("disk",agent))}},indent=2)+"\n")
        result,raw=execute("coding-agent",["--workload","coding-agent","--strict-qualification","--fixture-manifest",agent_manifest,"--kernel",kernel,"--initramfs",initramfs,"--disk",agent,"--expensive-coding-agent-bin",perf/"coding_agent_eval","--firecracker-bin",fc,"--firecracker-coding-agent-script",base/"scripts/run-coding-agent-firecracker-v3.py","--timeout-secs","180"])
        if raw and raw.get("status")=="PASS" and result["exit_code"]==0:
            try: result["functional_status"]="PASS" if validate_coding(raw) else "FAIL"
            except (KeyError,TypeError,ValueError) as exc:result.update(status="INVALID",error=str(exc))
        report["results"]["coding-agent"]=result
    else:report["results"]["coding-agent"]={"status":"BLOCKED","reason":"runner fixture unavailable"}
    report["functional_status"]="PASS" if len(report["results"])==1 and all(v["status"]=="PASS" and v.get("functional_status")=="PASS" for v in report["results"].values()) else "INCOMPLETE_OR_FAILED"
    save();print(json.dumps(report,indent=2));return 0 if report["functional_status"]=="PASS" else 1

if __name__=="__main__":raise SystemExit(main())
