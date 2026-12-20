import copy,hashlib,io,json,pathlib,tarfile,tempfile,unittest
from handoff import CFG,CLI,COUNTS,NAMES,unpack,verify_linkage
from ab import orders,TARGETS,DENSITY,ABLATIONS,paired,METRICS,settings,EXPECTED,supervised_ok
class FrontierIII(unittest.TestCase):
    def test_balance(self):
        for targets,cycles in ((TARGETS,2),(DENSITY,1),(ABLATIONS,1)):
            seq=list(orders(targets,cycles,137))
            self.assertEqual(len(seq),len(targets)*cycles)
            for i in range(len(targets)):
                self.assertEqual({t:sum(r[i]==t for r in seq) for t in targets},{t:cycles for t in targets})
        self.assertEqual(EXPECTED,422)
    def test_pairs(self):
        rows=[{"profile":"optimized","round":r,"target":t,"status":"PASS",**{k:10+i for k in METRICS}} for r in range(10) for i,t in enumerate(TARGETS)]
        result=paired(rows)["optimized"]["candidate_musl"]["firecracker"]
        self.assertEqual(result["valid_pairs"],10)
        self.assertEqual(result["median_difference"]["ready_ms"],-1)
        rows[0]["status"]="FAIL"
        self.assertEqual(paired(rows)["optimized"]["candidate_musl"]["baseline_gnu"]["valid_pairs"],9)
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
        for t in ("baseline_gnu","previous_gnu","firecracker"):
            env,_=settings(t,"optimized")
            self.assertFalse(any(k.startswith("EXPENSIVE_") for k in env))
            with self.assertRaises(ValueError):settings(t,"optimized","cpuid_off")
    def test_handoff_validation(self):
        elf=b"\x7fELF\x02\x01"+bytes(12)+b"\x3e\x00"
        payload={n:elf for n in NAMES}
        manifest={"schema_version":1,"source_commit":CFG["engine_commit"],"source_tree":CFG["source_tree"],"cargo_lock_sha256":CFG["lock_sha256"],"target":"x86_64-unknown-linux-gnu","toolchain":CFG["toolchain"],"omitted_vmlinux_sha256":CFG["qualification_kernel_sha256"],"files":{n:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()} for n,b in payload.items()}}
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
                lambda m:m["files"][NAMES[0]].update(bytes=0),
                lambda m:m.update(source_commit="0"*40),
                lambda m:m.update(target="x86_64-unknown-linux-musl"),
                lambda m:m.update(schema_version=2),
                lambda m:m.update(omitted_vmlinux_sha256="0"*64),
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

