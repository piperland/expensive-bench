import copy, hashlib, io,json,pathlib,subprocess,tarfile,tempfile,unittest
from handoff import CFG,CLI,COUNTS,NAMES,unpack
from ab import orders,TARGETS,paired,METRICS
from fixture import make_repo,allowed_package_path
class Frontier(unittest.TestCase):
    def test_balance(self):
        seq=list(orders(TARGETS,3,137))
        self.assertEqual(len(seq),12)
        for i in range(4):
            self.assertEqual({t:sum(r[i]==t for r in seq) for t in TARGETS},{t:3 for t in TARGETS})
    def test_pairs(self):
        rows=[{"profile":"optimized","round":r,"target":t,"status":"PASS",**{k:10+i for k in METRICS}} for r in range(12) for i,t in enumerate(TARGETS)]
        result=paired(rows)["optimized"]["candidate_musl"]["firecracker"]
        self.assertEqual(result["valid_pairs"],12)
        self.assertEqual(result["median_difference"]["ready_ms"],-1)
        self.assertEqual(paired(rows)["optimized"]["candidate_musl"]["candidate_gnu"]["median_difference"]["ready_ms"],1)
    def test_handoff_validation(self):
        elf=b"\x7fELF\x02\x01"+bytes(12)+b"\x3e\x00"
        payload={n:elf for n in NAMES}
        manifest={"schema_version":2,"source_commit":CFG["engine_commit"],"source_tree":CFG["source_tree"],"cargo_lock_sha256":CFG["lock_sha256"],"files":{n:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()} for n,b in payload.items()},"cli_variants":{n:{"bytes":123,"sha256":CFG["assets"][n]} for n in CLI}}
        with tempfile.TemporaryDirectory() as td:
            path=pathlib.Path(td)
            def archive(name,m,extra=None):
                with tarfile.open(path/name,"w:gz") as t:
                    files={**payload,"manifest.json":json.dumps(m).encode()}
                    if extra: files[extra]=b"x"
                    for n,b in files.items():
                        x=tarfile.TarInfo(n);x.size=len(b);t.addfile(x,io.BytesIO(b))
            archive("good",manifest);unpack(path/"good",path/"g","performance",False)
            bad=copy.deepcopy(manifest);bad["files"][NAMES[0]]["bytes"]+=1
            archive("bad",bad)
            with self.assertRaises(ValueError):unpack(path/"bad",path/"b","performance",False)
            archive("escape",manifest,"../x")
            with self.assertRaises(ValueError):unpack(path/"escape",path/"e","performance",False)
            bad=copy.deepcopy(manifest);bad["source_commit"]="0"*40
            archive("provenance",bad)
            with self.assertRaises(ValueError):unpack(path/"provenance",path/"p","performance",False)
    def test_ubuntu_gcc_helpers(self):
        for name in ("cc1","collect2","lto-wrapper"):
            self.assertTrue(allowed_package_path("/usr/libexec/gcc/x86_64-linux-gnu/13/"+name))
        for path in ("/usr/libexec/other/cc1","/usr/libexec/gcc-fake/cc1","/usr/libexec/gcc/../../private/cc1","relative/cc1","/home/runner/cc1"):
            self.assertFalse(allowed_package_path(path))
    def test_compiler_fixture_contract(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td);make_repo(p/"repo.tar")
            with tarfile.open(p/"repo.tar") as t:t.extractall(p,filter="data")
            c=p/"calc-repo"
            cmd=["gcc","-O2","-fno-use-linker-plugin","-static-libgcc","src/calc.c","tests/test_calc.c","-o","test_calc"]
            subprocess.run(cmd,cwd=c,check=True)
            r=subprocess.run([str(c/"test_calc")],capture_output=True,text=True)
            self.assertEqual(r.returncode,1);self.assertIn("FAIL pow(3,4)=3",r.stdout)
            (c/"src/calc.c").write_text('#include "calc.h"\nint64_t calc_add(int64_t a,int64_t b){return a+b;}\nint64_t calc_mul(int64_t a,int64_t b){return a*b;}\nint64_t calc_pow(int64_t b,uint32_t e){int64_t r=1;while(e--)r*=b;return r;}\n')
            subprocess.run(cmd,cwd=c,check=True)
            self.assertEqual(subprocess.check_output([str(c/"test_calc")],text=True).strip(),"TESTS_PASS:3/3")
            subprocess.run(["gcc","-O2","src/calc.c","src/main.c","-o","calc"],cwd=c,check=True)
            self.assertEqual(subprocess.check_output([str(c/"calc"),"3","4"],text=True).strip(),"CALC_OUT:81")
if __name__=="__main__":unittest.main()
