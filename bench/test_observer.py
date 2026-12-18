import pathlib
import tempfile
import types
import unittest
from run import run_one

class ObserverTests(unittest.TestCase):
    def observe(self, script, timeout=1):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            executable = root / "fixture"
            executable.write_text("#!/bin/sh\n" + script + "\n")
            executable.chmod(0o755)
            return run_one("native", types.SimpleNamespace(native=executable, timeout=timeout),
                           "optimized", root / "observation")
    def test_success_with_cpu_accounting(self):
        r = self.observe("printf 'BENCH_READY\\nBENCH_RESULT sum=500000500000 work_ns=1\\nBENCH_DONE\\n'")
        self.assertEqual(r["status"], "PASS", r)
        self.assertIn("cpu_total_ms", r)
        self.assertIn("wait4_maxrss_kib", r)
    def test_wrong_result(self):
        self.assertEqual(self.observe("printf 'BENCH_READY\\nBENCH_RESULT sum=1 work_ns=1\\nBENCH_DONE\\n'")["status"], "FAIL")
    def test_out_of_order(self):
        self.assertEqual(self.observe("printf 'BENCH_DONE\\nBENCH_READY\\nBENCH_RESULT sum=500000500000 work_ns=1\\n'")["status"], "FAIL")
    def test_missing_marker(self):
        self.assertEqual(self.observe("printf 'BENCH_READY\\nBENCH_DONE\\n'")["status"], "FAIL")
    def test_nonzero_exit(self):
        self.assertEqual(self.observe("printf 'BENCH_READY\\nBENCH_RESULT sum=500000500000 work_ns=1\\nBENCH_DONE\\n'; exit 1")["status"], "FAIL")
    def test_timeout(self):
        self.assertEqual(self.observe("sleep 5", timeout=0.1)["status"], "FAIL")

if __name__ == "__main__":
    unittest.main()
