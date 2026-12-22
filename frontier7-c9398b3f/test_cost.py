import unittest
from cost import validate_cost

class TestCost(unittest.TestCase):
    def sample(self):
        lines=[]
        for m in (128,256,512,1024):
            lines.append(f"ingest {m}MiB: bytes={m*1024**2} runs=3 p50_ms=100.00 throughput_mib_s={m*10}.00 samples=[99.00, 100.00, 101.00]")
            for n in (1,4,8):
                lines.append(f"pread_verify {m}MiB conc={n}: wall_ms=200.00 worker_p50_ms=100.00 worker_max_ms=150.00 total_cpu_ms={n*120}.00 cpu_ms_per_worker=120.00 vm_hwm_kib=14500")
        return lines
    def test_complete(self): self.assertEqual(len(validate_cost("\n".join(self.sample()))),16)
    def test_missing(self):
        with self.assertRaises(ValueError):validate_cost("\n".join(self.sample()[:-1]))
    def test_duplicate(self):
        with self.assertRaises(ValueError):validate_cost("\n".join(self.sample()+self.sample()[:1]))
    def test_wrong_denominator(self):
        with self.assertRaises(ValueError):validate_cost("\n".join(self.sample()).replace("runs=3","runs=5"))
