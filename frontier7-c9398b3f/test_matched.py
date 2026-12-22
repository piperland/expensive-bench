import copy, pathlib, unittest
from matched import validate_warm_cells

class TestMatched(unittest.TestCase):
    cli=pathlib.Path("/test/expensive")
    def report(self):
        runs=[]
        for mode in ("concurrent","sequential"):
            for n in (1,4,8):
                r={"clone_count":n,"passed_workers":n,"failed_workers":0,"concurrent":mode=="concurrent"}
                exp={"status":"PASS","report":dict(r,worker_binary=str(self.cli),controlled_resident_memory=None)}
                fc={"status":"PASS","report":r}
                a={"source":"controlled_resident_memory","valid":True,"cohort_size":n,"phase":"resident","scope":"cohort","methodology":"self","pss_kib":100}
                b=dict(a,methodology="external")
                cmp={"expensive_capacity_memory":a,"firecracker_capacity_memory":b,"pss_ratio_expensive_over_firecracker":None,"memory_ratio_omitted_reason":"methodology_mismatch"}
                runs.append({"mode":mode,"clones":n,"status":"PASS","expensive":exp,"firecracker":fc,"comparison":cmp})
        return {"schema_version":5,"run_mode":"strict_qualification","workload":"warm-clone","isolation_profile":"experimental","status":"PASS","runs":runs}
    def test_valid_functional_without_comparative_pss(self):
        out=validate_warm_cells(self.report(),self.cli)
        self.assertEqual(out["functional_status"],"PASS")
        self.assertEqual(out["controlled_memory_status"],"VALID_PER_ENGINE")
        self.assertEqual(out["competitive_memory_status"],"NOT_QUALIFIED")
    def test_invalid_ratio(self):
        r=self.report();r["runs"][0]["comparison"]["pss_ratio_expensive_over_firecracker"]=1
        with self.assertRaises(ValueError):validate_warm_cells(r,self.cli)
    def test_incomplete_matrix(self):
        r=self.report();r["runs"].pop()
        with self.assertRaises(ValueError):validate_warm_cells(r,self.cli)
    def test_wrong_worker_count(self):
        r=self.report();r["runs"][0]["firecracker"]["report"]["passed_workers"]=0
        with self.assertRaises(ValueError):validate_warm_cells(r,self.cli)
    def test_invalid_cohort_not_function_failure(self):
        r=self.report();r["runs"][0]["comparison"]["expensive_capacity_memory"]["cohort_size"]=0
        out=validate_warm_cells(r,self.cli)
        self.assertEqual(out["functional_status"],"PASS")
        self.assertEqual(out["controlled_memory_status"],"INCOMPLETE")
