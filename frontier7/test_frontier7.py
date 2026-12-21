import copy,hashlib,io,json,pathlib,tarfile,tempfile,unittest
from handoff import CFG,CLI,COUNTS,NAMES,unpack,verify_linkage
from warm import validate_warm
from ab import density_summary,orders,TARGETS,DENSITY,ABLATIONS,paired,METRICS,settings,EXPECTED,supervised_ok
class FrontierVII(unittest.TestCase):
    def test_balance(self):
        for targets,cycles in ((TARGETS,2),(DENSITY,1),(ABLATIONS,1)):
            seq=list(orders(targets,cycles,137))
            self.assertEqual(len(seq),len(targets)*cycles)
            for i in range(len(targets)):
                self.assertEqual({t:sum(r[i]==t for r in seq) for t in targets},{t:cycles for t in targets})
        self.assertEqual(EXPECTED,860)
    def test_pairs(self):
        rows=[{"profile":"optimized","round":r,"target":t,"status":"PASS",**{k:10+i for k in METRICS}} for r in range(10) for i,t in enumerate(TARGETS)]
        result=paired(rows)["optimized"]["candidate_musl"]["firecracker"]
        self.assertEqual(result["valid_pairs"],10)
        self.assertEqual(result["median_difference"]["ready_ms"],-1)
        rows[0]["status"]="FAIL"
        self.assertEqual(paired(rows)["optimized"]["candidate_musl"]["previous_gnu"]["valid_pairs"],9)
        with self.assertRaises(ValueError):paired(rows+[rows[1]])
    def test_modes(self):
        for t in ("candidate_gnu","candidate_musl"):
            default,cmd=settings(t,"optimized")
            off,c2=settings(t,"optimized","cpuid_off")
            self.assertEqual(cmd,c2);self.assertEqual(off["EXPENSIVE_CPUID_FILTER"],"off");self.assertEqual(default["EXPENSIVE_ACPI"],off["EXPENSIVE_ACPI"])
            off,c2=settings(t,"optimized","acpi_off_guest_off")
            self.assertEqual(off["EXPENSIVE_ACPI"],"off");self.assertEqual(off["EXPENSIVE_CPUID_FILTER"],"on");self.assertEqual(c2,cmd+" acpi=off")
            off,c2=settings(t,"optimized","acpi_missing_negative_control")
            self.assertEqual(c2,cmd);self.assertEqual(off["EXPENSIVE_ACPI"],"off")
        for t in ("previous_musl","previous_gnu","firecracker"):
            env,_=settings(t,"optimized")
            self.assertFalse(any(k.startswith("EXPENSIVE_") for k in env))
            with self.assertRaises(ValueError):settings(t,"optimized","cpuid_off")
    def test_handoff_validation(self):
        elf=b"\x7fELF\x02\x01"+bytes(12)+b"\x3e\x00"
        payload={n:elf for n in NAMES}
        manifest={"schema_version":1,"archive": "expensive-perf-qualify-x86_64.tar.gz","kind":"perf-qualification-suite","commit":CFG["engine_commit"],"tree":CFG["source_tree"],"branch":CFG["branch"],"target":"x86_64-unknown-linux-gnu","files":{n:{"size_bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()} for n,b in payload.items()}}
        with tempfile.TemporaryDirectory() as td:
            path=pathlib.Path(td)
            def archive(name,m,extra=None):
                with tarfile.open(path/name,"w:gz") as t:
                    files={**payload,"manifest.json":json.dumps(m).encode()}
                    if extra:files[extra]=b"x"
                    for n,b in files.items():
                        x=tarfile.TarInfo(n);x.size=len(b);t.addfile(x,io.BytesIO(b))
            archive("good",manifest);unpack(path/"good",path/"g","performance",False)
            for i,mutate in enumerate((
                lambda m:m["files"][NAMES[0]].update(size_bytes=0),
                lambda m:m.update(commit="0"*40),
                lambda m:m.update(target="x86_64-unknown-linux-musl"),
                lambda m:m.update(schema_version=2),
                lambda m:m.update(omitted_vmlinux_sha256="0"*64),
                lambda m:m.update(branch="wrong"),
                lambda m:m.update(kind="runtime-binary"),
                lambda m:m.update(archive="other.tar.gz"),
            )):
                bad=copy.deepcopy(manifest);mutate(bad);archive(str(i),bad)
                with self.assertRaises(ValueError):unpack(path/str(i),path/("bad"+str(i)),"performance",False)
            archive("escape",manifest,"../x")
            with self.assertRaises(ValueError):unpack(path/"escape",path/"e","performance",False)
    def test_supervised_report(self):
        good={"outcome":"normal_completion","worker_exit_code":0,"reaped":True,"stdout_truncated":False,"stderr_truncated":False,"vm_report":{"qualification":"qualified","termination":"orderly_shutdown"}}
        self.assertTrue(supervised_ok(good,0))
        self.assertFalse(supervised_ok(good,1))
        for fields in ({"reaped":False},{"stdout_truncated":True},{"stderr_truncated":True},{"worker_exit_code":1},{"vm_report":{}},{"outcome":"timeout"}):
            self.assertFalse(supervised_ok({**good,**fields},0))
        self.assertFalse(supervised_ok(None,0))
    def test_density_counts_and_cpu(self):
        row={"target":"candidate_musl","concurrency":2,"wall_ms":100,"samples":[{"status":"PASS","cpu_total_ms":20,"ready_ms":10,"wait4_maxrss_kib":25},{"status":"PASS","cpu_total_ms":40,"ready_ms":20,"wait4_maxrss_kib":30}]}
        r=density_summary([row])["2"]["candidate_musl"]
        self.assertEqual(r["cpu_ms_per_completed_workload"],30)
        self.assertEqual(r["completed_per_sec"],20)
        row["samples"][0]["status"]="FAIL"
        self.assertEqual(density_summary([row])["2"]["candidate_musl"]["passed_batches"],0)
    def test_warm_contract(self):
        def worker(i):
            pid=100+i
            return {"exit_code":0,"timed_out":False,"disk_cleaned_up":True,"reaped":True,"pidfd_used":True,"supervised_outcome":"normal_completion","disk_copy_us":20,"supervisor_cpu_us":30,"supervisor_wall_us":2000,"instance_id":str(i),"worker_report":{"pid":pid,"instance_id":str(i),"mac":str(i),"confinement":{"pid":pid,"pgid":pid,"seccomp_mode":2,"no_new_privs":True,"dumpable":0,"rlimit_core_cur":0,"rlimit_core_max":0},"command_outputs":["WROTE:12:ISO_WORKER_"+str(i),"READ:ISO_WORKER_"+str(i)],"filesystem_confinement":{"fs_open_blocked_by_seccomp":True},"memory_verify_us":90,"disk_hash_us":10,"restore_us":250,"total_worker_us":500,"memory":{"vm_rss_kib":100,"pss_kib":50,"vm_pte_kib":12,"private_dirty_kib":2,"private_clean_kib":2,"shared_clean_kib":2,"shared_dirty_kib":2},"cpu":{"user_time_us":200,"sys_time_us":100}}}
        good={"mode":"isolated_warm_clone_bench","isolation_profile":"experimental","concurrent":True,"worker_binary":"/test/cli","clone_count":2,"passed_workers":2,"failed_workers":0,"workers":[worker(0),worker(1)],"template_memory_bytes":128*1024**2,"template_memory_sha256":"0"*64,"cold_base_boot_us":1000,"cold_template_ingest_us":1000,"aggregate_memory_verify_us":180,"aggregate_disk_hash_us":20,"aggregate_disk_copy_us":40,"aggregate_wall_us":3000,"all_seccomp_enforced":True,"all_fs_confinement_enforced":True,"all_pidfd_reaped":True,"all_divergent_disk_writes_verified":True,"all_disks_cleaned_up":True,"template_evicted_cleanly":True,"active_workers_after":0}
        good.update(aggregate_pss_kib=100,summed_staggered_worker_pss_kib=100,
                    simultaneous_peak_aggregate_pss_kib=200,simultaneous_peak_live_processes=3,
                    simultaneous_sample_count=5,sampled_aggregate_pss_telemetry={
                    "scope":"supervisor_and_live_workers","methodology":"sequential_/proc/<pid>/smaps_rollup_pass_distinct_from_instantaneous_host_physical_ram",
                    "requested_interval_ms":5,"actual_mean_interval_ms":6,"sample_count":5,
                    "mean_collection_duration_us":10,"max_collection_duration_us":20,"total_measurement_overhead_us":50,
                    "successful_process_observations":12,"unavailable_process_observations":1,
                    "peak_sampled_aggregate_pss_kib":200,"peak_sampled_process_count":3})
        self.assertEqual(validate_warm(copy.deepcopy(good),2,"/test/cli")["production_isolation_status"],"NOT_QUALIFIED")
        self.assertEqual(validate_warm(copy.deepcopy(good),2,"/test/cli")["sampled_aggregate_memory_status"],"WORKER_OBSERVED")
        for change in ({"sample_count":0},{"peak_sampled_process_count":4},{"total_measurement_overhead_us":1000},{"actual_mean_interval_ms":0},{"unavailable_process_observations":99}):
            bad=copy.deepcopy(good)
            bad["sampled_aggregate_pss_telemetry"].update(change)
            with self.assertRaises(ValueError): validate_warm(bad,2,"/test/cli")
        bad=copy.deepcopy(good);bad["simultaneous_peak_aggregate_pss_kib"]=0
        with self.assertRaises(ValueError): validate_warm(bad,2,"/test/cli")
        for mutate in (lambda x:x.update(passed_workers=1),lambda x:x.update(all_fs_confinement_enforced=False),lambda x:x["workers"][0].update(reaped=False),lambda x:x["workers"][0]["worker_report"].update(memory_verify_us=0),lambda x:x["workers"][0]["worker_report"].update(command_outputs=["err","READ:ISO_WORKER_0"]),lambda x:x["workers"][0]["worker_report"]["confinement"].update(seccomp_mode=0),lambda x:x["workers"][1].update(worker_report=x["workers"][0]["worker_report"])):
            b=copy.deepcopy(good);mutate(b)
            with self.assertRaises(ValueError):validate_warm(b,2,"/test/cli")
        b=copy.deepcopy(good);b["concurrent"]=False
        self.assertEqual(validate_warm(b,2,"/test/cli",False)["engine_supervisor_cpu_accounting_status"],"THREAD_CPU_REPORTED_INDEPENDENT_TREE_TIMING_AUTHORITATIVE")
        b=copy.deepcopy(good);b["workers"][0]["worker_report"]["memory"]["pss_kib"]=None
        self.assertEqual(validate_warm(b,2,"/test/cli")["memory_telemetry_status"],"INCOMPLETE")
    def test_observer_forwards_environment(self):
        # Native fake guest protocol exercises subprocess env without KVM.
        import ab
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td);script=p/"guest"
            script.write_text("#!/bin/sh\nprintf '%s\\n' \"$EXPENSIVE_ACPI\"\nprintf '%s\\n' EXPENSIVE_USERSPACE_INIT EXPENSIVE_READY BENCH_READY EXPENSIVE_RESULT:primes=1229,checksum=0xe71f1f2b0d47a648 'BENCH_RESULT primes=1229 checksum=0xe71f1f2b0d47a648 work_ns=1' EXPENSIVE_SHUTDOWN BENCH_DONE\n")
            script.chmod(0o755)
            args=SimpleNamespace(native=script,timeout=3,env={"PATH":"/usr/bin:/bin","EXPENSIVE_ACPI":"off"})
            r=ab.obs.run_one("native",args,"optimized",p/"out")
            self.assertEqual(r["status"],"PASS");self.assertTrue((p/"out/console.log").read_text().startswith("off\n"))
if __name__=="__main__":unittest.main()

