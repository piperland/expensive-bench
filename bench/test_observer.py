import pathlib
import tempfile
import types
import unittest
from run import run_one, EXPECTED_PROTOCOL

VALID = ("EXPENSIVE_USERSPACE_INIT\nEXPENSIVE_READY\nBENCH_READY\n"
         "EXPENSIVE_RESULT:primes=1229,checksum=0xe71f1f2b0d47a648\n"
         "BENCH_RESULT primes=1229 checksum=0xe71f1f2b0d47a648 work_ns=1\n"
         "EXPENSIVE_SHUTDOWN\nBENCH_DONE\n")

class ObserverTests(unittest.TestCase):
    def observe(self, script, timeout=1):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            executable = root / "fixture"
            executable.write_text("#!/bin/sh\n" + script + "\n")
            executable.chmod(0o755)
            return run_one("native", types.SimpleNamespace(native=executable, timeout=timeout),
                           "optimized", root / "observation")

    def markers(self, text=VALID, suffix=""):
        return self.observe("printf '%s' '" + text + "'" + suffix)

    def test_success_with_cpu_accounting(self):
        r = self.markers()
        self.assertEqual(r["status"], "PASS", r)
        self.assertEqual(r["guest_protocol"], EXPECTED_PROTOCOL)
        self.assertIn("cpu_total_ms", r)
        self.assertIn("wait4_maxrss_kib", r)

    def test_wrong_result(self):
        self.assertEqual(self.markers(VALID.replace("BENCH_RESULT primes=1229", "BENCH_RESULT primes=1"))["status"], "FAIL")

    def test_wrong_guest_result(self):
        self.assertEqual(self.markers(VALID.replace("EXPENSIVE_RESULT:primes=1229", "EXPENSIVE_RESULT:primes=1"))["status"], "FAIL")

    def test_out_of_order(self):
        self.assertEqual(self.markers(VALID.replace("EXPENSIVE_READY\nBENCH_READY", "BENCH_READY\nEXPENSIVE_READY"))["status"], "FAIL")

    def test_missing_marker(self):
        self.assertEqual(self.markers(VALID.replace("EXPENSIVE_SHUTDOWN\n", ""))["status"], "FAIL")

    def test_duplicate_marker(self):
        self.assertEqual(self.markers(VALID.replace("BENCH_READY", "BENCH_READY\nBENCH_READY"))["status"], "FAIL")

    def test_nonzero_exit(self):
        self.assertEqual(self.markers(suffix="; exit 1")["status"], "FAIL")

    def test_timeout(self):
        self.assertEqual(self.observe("sleep 5", timeout=0.1)["status"], "FAIL")

if __name__ == "__main__":
    unittest.main()
