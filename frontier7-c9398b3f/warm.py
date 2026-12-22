"""Validate the actual env-based experimental warm-worker contract; not a security certificate."""
import math, re, json

LEVELS=(1,4,8)
REPS=2
def positive(x):
    return type(x) in (int,float) and math.isfinite(x) and x>0

def validate_warm(report, expected, cli, concurrent=True):
    if report["mode"]!="isolated_warm_clone_bench" or report["isolation_profile"]!="experimental" or report["concurrent"] is not concurrent or report["worker_binary"]!=str(cli):
        raise ValueError("wrong benchmark contract")
    if report["clone_count"]!=expected or report["passed_workers"]!=expected or report["failed_workers"]!=0 or len(report["workers"])!=expected:
        raise ValueError("worker denominator mismatch")
    if report["template_memory_bytes"]!=128*1024**2 or not re.fullmatch("[0-9a-f]{64}",report["template_memory_sha256"]):
        raise ValueError("template provenance missing")
    if not all(positive(report[k]) for k in ("cold_base_boot_us","cold_template_ingest_us","aggregate_wall_us","aggregate_memory_verify_us","aggregate_disk_hash_us","aggregate_disk_copy_us")):
        raise ValueError("invalid aggregate timings")
    if any(report[k] is not True for k in ("all_seccomp_enforced","all_fs_confinement_enforced","all_pidfd_reaped","all_divergent_disk_writes_verified","all_disks_cleaned_up","template_evicted_cleanly")) or report["active_workers_after"]!=0:
        raise ValueError("worker functional gate failed")
    pids=set(); ids=set(); macs=set(); telemetry_complete=True
    for i,worker in enumerate(report["workers"]):
        if worker["exit_code"]!=0 or worker["timed_out"] is not False or worker["disk_cleaned_up"] is not True or worker["reaped"] is not True or worker["pidfd_used"] is not True or worker["supervised_outcome"]!="normal_completion":
            raise ValueError("worker exit/cleanup gate failed")
        if not positive(worker["supervisor_wall_us"]) or not positive(worker["disk_copy_us"]) or type(worker["supervisor_cpu_us"]) is not int or worker["supervisor_cpu_us"]<0:
            raise ValueError("missing supervisor timing")
        w=worker["worker_report"]; c=w["confinement"]; mem=w["memory"]; cpu=w["cpu"]
        if w["filesystem_confinement"]["fs_open_blocked_by_seccomp"] is not True or not all(positive(w[k]) for k in ("memory_verify_us","disk_hash_us")):
            raise ValueError("filesystem or integrity telemetry mismatch")
        marker=f"ISO_WORKER_{i}"
        if w["command_outputs"]!=[f"WROTE:{len(marker)}:{marker}",f"READ:{marker}"]:
            raise ValueError("actual write/read response mismatch")
        if type(w["pid"]) is not int or w["pid"]<=0 or w["pid"] in pids or w["instance_id"]!=worker["instance_id"] or w["instance_id"] in ids or w["mac"] in macs:
            raise ValueError("duplicate or invalid process/instance identity")
        pids.add(w["pid"]);ids.add(w["instance_id"]);macs.add(w["mac"])
        if c["pid"]!=w["pid"] or c["pgid"]!=w["pid"] or c["seccomp_mode"]!=2 or c["no_new_privs"] is not True or c["dumpable"]!=0 or c["rlimit_core_cur"]!=0 or c["rlimit_core_max"]!=0:
            raise ValueError("confinement telemetry mismatch")
        if not all(positive(w[k]) for k in ("restore_us","total_worker_us")) or w["restore_us"]>w["total_worker_us"]:
            raise ValueError("bad worker timing")
        if any(type(cpu[k]) is not int or cpu[k]<0 for k in ("user_time_us","sys_time_us")) or cpu["user_time_us"]+cpu["sys_time_us"]<=0:
            raise ValueError("CPU timing missing")
        if not positive(mem["vm_rss_kib"]) or any(type(mem.get(k)) is not int or mem[k]<0 for k in ("pss_kib","private_dirty_kib","private_clean_kib","shared_clean_kib","shared_dirty_kib","vm_pte_kib")):
            telemetry_complete=False
    # Periodic telemetry is diagnostic only; the comparator records a separate resident phase.
    t=report["sampled_aggregate_pss_telemetry"]
    if not isinstance(t,dict) or not t.get("scope") or not t.get("methodology"):
        raise ValueError("missing sampled memory scope")
    if report.get("controlled_resident_memory") is not None:
        raise ValueError("controlled resident phase contaminated latency batch")
    report["sampled_aggregate_memory_status"]="DIAGNOSTIC_ONLY"
    report["memory_telemetry_status"]="COMPLETE_PER_WORKER" if telemetry_complete else "INCOMPLETE"
    report["production_isolation_status"]="NOT_QUALIFIED"
    return report
