"""Non-KVM regression checks for the toolchain and final report gates."""
import copy,importlib.util,pathlib,unittest
from coding_agent_v3 import validate_coding
p=pathlib.Path(__file__).resolve().parent/"scripts/run-coding-agent-firecracker-v3.py"
spec=importlib.util.spec_from_file_location("fc_agent_v3",p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class TestV3(unittest.TestCase):
    def test_path_applies_to_each_command(self):
        for tag in ("preflight","s1","s2","s3","s4","s5"):
            self.assertEqual(m.command_frame(tag,"test -x /usr/bin/ld"),f"CMD:{tag}:export PATH=/usr/bin:/bin; test -x /usr/bin/ld\n".encode())
    def test_preflight_requires_actual_link(self):
        r={"exit_code":0,"output_lines":["AGENT_PATH=/usr/bin:/bin","AGENT_LD=/usr/bin/ld","AGENT_TOOLCHAIN_LINK_OK"]}
        self.assertTrue(m.toolchain_preflight_valid(r))
        r["output_lines"].pop()
        self.assertFalse(m.toolchain_preflight_valid(r))
    def test_preflight_exit_must_pass(self):
        r={"exit_code":1,"output_lines":["AGENT_PATH=/usr/bin:/bin","AGENT_LD=/usr/bin/ld","AGENT_TOOLCHAIN_LINK_OK"]}
        self.assertFalse(m.toolchain_preflight_valid(r))
    def test_initial_compile_failure_not_masked(self):
        self.assertIn("&& { ./test_calc;",m.INITIAL_TEST_COMMAND)
        self.assertIn('test "$rc" -eq 1',m.INITIAL_TEST_COMMAND)
        self.assertNotIn("&& ./test_calc; echo",m.INITIAL_TEST_COMMAND)
    def report(self):
        steps=[{"step":s,"ok":True,"exit_code":0} for s in ("extract_repo","compile_and_initial_test","edit_recompile_verify","restored_first_cmd","followup_verify")]
        report={"host_disk_persisted":True,"memory_mib":256,"vcpus":1,"steps":steps}
        fc=dict(copy.deepcopy(report),guest_path="/usr/bin:/bin",fixture_preflight_ok=True,fixture_preflight={"exit_code":0,"output_lines":["AGENT_PATH=/usr/bin:/bin","AGENT_LD=/usr/bin/ld","AGENT_TOOLCHAIN_LINK_OK"]},host_disk_verification={"exit_code":0,"stdout":"AGENT_PERSIST_MARKER_OK\n"})
        return {"schema_version":5,"workload":"coding-agent","status":"PASS","expensive":{"status":"PASS","validation_errors":[],"report":report},"firecracker":{"status":"PASS","validation_errors":[],"report":fc}}
    def test_valid_report(self):
        self.assertTrue(validate_coding(self.report()))
    def test_missing_link_marker_fails(self):
        r=self.report();r["firecracker"]["report"]["fixture_preflight"]["output_lines"].pop()
        self.assertFalse(validate_coding(r))
    def test_masked_step_failure_fails(self):
        r=self.report();r["firecracker"]["report"]["steps"][1]["exit_code"]=1
        self.assertFalse(validate_coding(r))
    def test_host_marker_missing_fails(self):
        r=self.report();r["firecracker"]["report"]["host_disk_verification"]["stdout"]=""
        self.assertFalse(validate_coding(r))
