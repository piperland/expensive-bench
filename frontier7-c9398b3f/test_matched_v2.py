import copy, pathlib, unittest
from matched_v2 import validate_warm_cells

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
                def raw(x):
                    return dict({k:x[k] for k in ("phase","scope","methodology")},expected_worker_count=n,workers_reached_barrier=n,workers_captured_while_resident=n,workers_succeeded=n,observed_worker_count=n,unavailable_worker_count=0,supervisor_observed=True,coordination_succeeded=True,all_workloads_succeeded=True,capacity_measurement_valid=True,barrier_timed_out=False,cohort_coverage_ratio=1,coverage_ratio=1,simultaneous_aggregate_pss_kib=100,supervisor_pss_kib=25,workers_aggregate_pss_kib=75)
                if mode=="concurrent":exp["controlled_resident_memory"]=raw(a);fc["controlled_resident_memory"]=raw(b)
                cmp={"memory_qualification_status":"VALID","comparative_qualification_status":"OMITTED_METHODOLOGY_MISMATCH","metrics":{"expensive_capacity_memory":a,"firecracker_capacity_memory":b,"pss_ratio_expensive_over_firecracker":None,"memory_ratio_omitted_reason":"methodology_mismatch"}}
                runs.append({"mode":mode,"clones":n,"status":"PASS","expensive":exp,"firecracker":fc,"comparison":cmp})
        return {"schema_version":5,"run_mode":"strict_qualification","workload":"warm-clone","isolation_profile":"experimental","status":"PASS","runs":runs}
    def test_valid_functional_without_comparative_pss(self):
        out=validate_warm_cells(self.report(),self.cli)
        self.assertEqual(out["functional_status"],"PASS")
        self.assertEqual(out["controlled_memory_status"],"VALID_PER_ENGINE")
        self.assertEqual(out["competitive_memory_status"],"NOT_QUALIFIED")
    def test_invalid_ratio(self):
        r=self.report();r["runs"][0]["comparison"]["metrics"]["pss_ratio_expensive_over_firecracker"]=1
        with self.assertRaises(ValueError):validate_warm_cells(r,self.cli)
    def test_incomplete_matrix(self):
        r=self.report();r["runs"].pop()
        with self.assertRaises(ValueError):validate_warm_cells(r,self.cli)
    def test_wrong_worker_count(self):
        r=self.report();r["runs"][0]["firecracker"]["report"]["passed_workers"]=0
        with self.assertRaises(ValueError):validate_warm_cells(r,self.cli)
    def test_invalid_cohort_not_function_failure(self):
        r=self.report();r["runs"][0]["comparison"]["metrics"]["expensive_capacity_memory"]["cohort_size"]=0
        out=validate_warm_cells(r,self.cli)
        self.assertEqual(out["functional_status"],"PASS")
        self.assertEqual(out["controlled_memory_status"],"INCOMPLETE")
    def test_old_flat_schema_rejected(self):
        r=self.report(); row=r["runs"][0]; row["comparison"]=row["comparison"]["metrics"]
        with self.assertRaises(KeyError):validate_warm_cells(r,self.cli)
    def test_missing_raw_cohort_not_qualified(self):
        r=self.report();r["runs"][0]["expensive"]["controlled_resident_memory"].pop("workers_reached_barrier")
        self.assertEqual(validate_warm_cells(r,self.cli)["controlled_memory_status"],"INCOMPLETE")
