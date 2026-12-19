import hashlib
import io
import json
import pathlib
import tarfile
import tempfile
import unittest

from run import extract_performance, validate_output, validate_storage, NAMES, ENV_KEYS

COMMIT = "a" * 40
KERNEL = "b" * 64

def make_archive(path, extra=None, wrong_command=False):
    elf = b"\x7fELF\x02\x01"+bytes(12)+b"\x3e\x00"
    manifest = {"engine_commit": COMMIT, "pinned_vmlinux_sha256": KERNEL,
                "files": {name: hashlib.sha256(elf).hexdigest() for name in NAMES},
                "execution_contracts": {n: {"command":"./"+n,"requires_kvm":bool(ENV_KEYS[n]),
                                           "env": {k:"placeholder" for k in ENV_KEYS[n]}} for n in NAMES}}
    if wrong_command:
        manifest["execution_contracts"]["sha256_bench"]["command"] = "sh -c false"
    content = {"manifest.json": json.dumps(manifest).encode(), **{n:elf for n in NAMES}}
    if extra:
        content[extra] = b"bad"
    with tarfile.open(path,"w:gz") as t:
        for name, data in content.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            t.addfile(member,io.BytesIO(data))

class Tests(unittest.TestCase):
    def test_archive_valid(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td); make_archive(p/"a.tar.gz")
            self.assertEqual(extract_performance(p/"a.tar.gz",p/"out",COMMIT,KERNEL)["engine_commit"],COMMIT)

    def test_unexpected_archive_member(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td);make_archive(p/"a.tar.gz","../bad")
            with self.assertRaises(ValueError):
                extract_performance(p/"a.tar.gz",p/"out",COMMIT,KERNEL)

    def test_contract_not_command_execution(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td);make_archive(p/"a.tar.gz",wrong_command=True)
            with self.assertRaises(ValueError):
                extract_performance(p/"a.tar.gz",p/"out",COMMIT,KERNEL)

    def test_manifest_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td);make_archive(p/"a.tar.gz")
            with self.assertRaises(ValueError):
                extract_performance(p/"a.tar.gz",p/"out","c"*40,KERNEL)

    def test_snapshot_requires_all_clones(self):
        s={"vcpus":1,"clones":[{"clone_index":i,"http_ok":True,"divergent_write_ok":True} for i in range(4)],
           "repeated_restore_attempts":10,"repeated_restore_successes":10,"fd_before":4,"fd_after":4,
           "boot_to_ready_ms":1,"snapshot_create_ms":1,"manifest_bytes":1,"memory_file_bytes":128*1024**2,"memory_file_allocated_bytes":4096}
        t={**s,"vcpus":2}
        validate_output("snapshot_bench",json.dumps({"vcpu_1":s,"vcpu_2":t}))
        t={**t,"repeated_restore_successes":9}
        with self.assertRaises(ValueError):
            validate_output("snapshot_bench",json.dumps({"vcpu_1":s,"vcpu_2":t}))

    def test_storage_sizes_required(self):
        for mib in (128, 256):
            good={"logical":mib*1024**2, "allocated":4096}
            validate_storage(good,"logical","allocated",mib)
            for bad in ({**good,"logical":0}, {**good,"allocated":-512},
                        {**good,"allocated":True}, {**good,"allocated":3}):
                with self.assertRaises(ValueError):
                    validate_storage(bad,"logical","allocated",mib)
            with self.assertRaises(KeyError):
                validate_storage({"logical":good["logical"]},"logical","allocated",mib)

    def test_memfd_denominators(self):
        good="128MiB: bytes=134217728 runs=5 p50_ms=3.00 throughput_mib_s=40000.00 samples=[1,2,3,4,5]\n256MiB: bytes=268435456 runs=5 p50_ms=3.00 throughput_mib_s=40000.00 samples=[1,2,3,4,5]\n"
        self.assertEqual(len(validate_output("memfd_ingest_bench",good)),2)
        with self.assertRaises(ValueError):
            validate_output("memfd_ingest_bench",good.replace("runs=5","runs=4"))

    def test_agent_reclamation(self):
        with self.assertRaises((ValueError,KeyError)):
            validate_output("coding_agent_eval",json.dumps({"runtime":"expensive","memory_mib":256,"vcpus":1,"host_disk_persisted":False}))

if __name__=="__main__":
    unittest.main()
