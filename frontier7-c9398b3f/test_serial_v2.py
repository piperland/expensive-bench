"""Non-KVM exact frame, acknowledgement and echo tests."""
import importlib.util, pathlib, unittest
p=pathlib.Path(__file__).resolve().parent/"scripts/run-coding-agent-firecracker-v2.py"
spec=importlib.util.spec_from_file_location("fc_agent_v2",p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class TestSerial(unittest.TestCase):
    def test_fragmented_done_and_following_frame(self):
        f=m.SerialFrames();f.feed(b"calc.c\r\nDONE:s1:")
        self.assertEqual(f.pop_line(),"calc.c"); self.assertIsNone(f.pop_line())
        f.feed(b"0\r\nPONG:check\n")
        self.assertEqual(m.parse_done(f.pop_line(),"s1"),0)
        self.assertEqual(f.pop_line(),"PONG:check")
    def test_wrong_tag_prefix_or_incomplete(self):
        for line in ("DONE:s2:0","DONE:s1:","CMD:s1:echo DONE:s1:0","DONE:s1:0junk"):
            self.assertIsNone(m.parse_done(line,"s1"))
        self.assertEqual(m.parse_done("DONE:s1:127","s1"),127)
    def test_step_exact_output_and_exit_status(self):
        resp={"exit_code":0,"output_lines":["TESTS_PASS:3/3","AGENT_PERSIST_MARKER_OK"],"transcript":[]}
        self.assertTrue(m.step_result("followup",1,resp,["TESTS_PASS:3/3","AGENT_PERSIST_MARKER_OK"])["ok"])
        resp["exit_code"]=1
        self.assertFalse(m.step_result("followup",1,resp,["AGENT_PERSIST_MARKER_OK"])["ok"])
        resp["exit_code"]=0;resp["output_lines"]=["CMD:s5:echo AGENT_PERSIST_MARKER_OK"]
        self.assertFalse(m.step_result("followup",1,resp,["AGENT_PERSIST_MARKER_OK"])["ok"])
    def test_buffer_limit(self):
        f=m.SerialFrames()
        with self.assertRaises(RuntimeError):f.feed(b"x"*(1024*1024+1))
