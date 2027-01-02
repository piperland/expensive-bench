#!/usr/bin/env python3
"""Executable offline regression tests for Frontier XIII.1 workflow orchestration."""
from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import orchestration as orch  # noqa: E402


def release_metadata(assets: list[dict] | None = None) -> dict:
    if assets is None:
        assets = [
            {
                "name": name,
                "digest": "sha256:" + sha,
                "size": size,
                "state": "uploaded",
                "browser_download_url": f"https://github.com/piperland/expensive-bench/releases/download/{orch.RELEASE_TAG}/{name}",
            }
            for name, (sha, size) in orch.EXPECTED_ASSETS.items()
        ]
    return {
        "tag_name": orch.RELEASE_TAG,
        "draft": False,
        "prerelease": True,
        "target_commitish": orch.RELEASE_TARGET,
        "assets": assets,
    }


def package_fixture(root: pathlib.Path, target: str) -> tuple[pathlib.Path, pathlib.Path, dict[str, str]]:
    package = root / target
    package.mkdir()
    kernel = root / f"{target}-qualification-vmlinux"
    kernel.write_bytes(b"controlled offline kernel substitute")
    local_fixture_hashes = {
        "initramfs.cpio.gz": hashlib.sha256((target + "-initramfs").encode()).hexdigest(),
        "disk.ext4": hashlib.sha256((target + "-disk").encode()).hexdigest(),
    }
    files: dict[str, dict[str, object]] = {}
    for name in orch.EXPECTED_PACKAGE_FILES:
        payload = (target + ":" + name).encode()
        path = package / name
        path.write_bytes(payload)
        if name in orch.CORE_SUITES:
            path.chmod(0o755)
        files[name] = {"sha256": hashlib.sha256(payload).hexdigest(), "size_bytes": len(payload)}
    for name, content in (("initramfs.cpio.gz", target + "-initramfs"), ("disk.ext4", target + "-disk")):
        (package / name).write_bytes(content.encode())
        files[name] = {
            "sha256": local_fixture_hashes[name],
            "size_bytes": len(content.encode()),
        }
    manifest = {
        "schema_version": 1,
        "archive": orch.ARCHIVE_NAMES[target],
        "kind": "kvm-qualification-suite-no-kernel",
        "frontier": orch.STUDY_FRONTIER,
        "branch": orch.ENGINE_BRANCH,
        "commit": orch.ENGINE_COMMIT,
        "tree": orch.ENGINE_TREE,
        "target": "x86_64-unknown-linux-gnu" if target == "gnu" else "x86_64-unknown-linux-musl",
        "files": files,
        "omitted_vmlinux_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
        "kvm_hardware_tests_expected": orch.KVM_HARDWARE_TESTS_EXPECTED_PER_TARGET,
        "parent_frontier_xiii_1_commit": orch.PARENT_FRONTIER_XIII_1_COMMIT,
        "parent_frontier_xiv_commit": orch.PARENT_FRONTIER_XIV_COMMIT,
    }
    (package / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return package, kernel, local_fixture_hashes


def write_doctor_receipts(path: pathlib.Path) -> None:
    path.mkdir()
    for target in ("gnu", "musl"):
        (path / f"{target}-expensive-doctor-status.txt").write_text(
            f"target={target}\ncommand=expensive doctor\nexit_code=0\nstatus=PASS\n",
            encoding="utf-8",
        )


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class FrontierXIII1OrchestrationTests(unittest.TestCase):
    def test_pinned_release_and_four_asset_allowlist_are_exact(self) -> None:
        release = release_metadata()
        validated = orch.validate_release_metadata(release)
        self.assertEqual(set(validated), set(orch.EXPECTED_ASSETS))
        self.assertEqual(orch.RELEASE_TAG, "qualification-xiv.1-42bbc398")
        self.assertEqual(orch.RELEASE_TARGET, "067da4e160d6285c3203dd0e7fb9acbfc2d47ba4")
        self.assertEqual(len(orch.EXPECTED_ASSETS), 3)

    def test_old_red_missing_metadata_then_current_fetch_validate_and_consume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            metadata_path = root / "artifacts" / "xiii-release.json"
            # Old workflow behavior: read a path no producer created.
            with self.assertRaises(FileNotFoundError):
                json.loads(metadata_path.read_text(encoding="utf-8"))

            release = release_metadata()
            raw = json.dumps(release).encode()
            orch.fetch_release_metadata(
                metadata_path,
                opener=lambda _request, timeout: Response(raw),
                tag_lookup=lambda: f"{orch.RELEASE_TARGET}\trefs/tags/{orch.RELEASE_TAG}\n",
            )
            self.assertEqual(metadata_path.read_bytes(), raw)
            self.assertEqual(set(orch.load_release_metadata(metadata_path)), set(release))

            # Exercise the same digest-addressed consumer with an offline payload.
            payload = b"controlled release asset"
            digest = hashlib.sha256(payload).hexdigest()
            asset_name = "offline-test-asset"
            expected_assets = {asset_name: (digest, len(payload))}
            offline = release_metadata([{
                "name": asset_name, "digest": "sha256:" + digest, "size": len(payload),
                "state": "uploaded",
                "browser_download_url": f"https://github.com/piperland/expensive-bench/releases/download/{orch.RELEASE_TAG}/{asset_name}",
            }])
            offline_path = root / "offline-release.json"
            offline_path.write_text(json.dumps(offline), encoding="utf-8")
            with mock.patch.object(orch, "EXPECTED_ASSETS", expected_assets):
                downloaded = orch.download_asset_by_sha(
                    offline_path, digest, len(payload), root / "assets" / asset_name,
                    opener=lambda request, timeout: Response(payload),
                )
            self.assertEqual(downloaded.read_bytes(), payload)

    def test_release_metadata_mismatch_or_tag_divergence_is_preserved_and_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bad = release_metadata()
            bad["target_commitish"] = "0" * 40
            dest = root / "bad-release.json"
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                orch.fetch_release_metadata(
                    dest, opener=lambda _request, timeout: Response(json.dumps(bad).encode()),
                    tag_lookup=lambda: f"{orch.RELEASE_TARGET}\trefs/tags/{orch.RELEASE_TAG}\n",
                )
            self.assertTrue(dest.is_file(), "raw mismatching metadata remains available for review")
            with self.assertRaisesRegex(ValueError, "does not resolve"):
                orch.verify_tag_target(f"{'1' * 40}\trefs/tags/{orch.RELEASE_TAG}\n")
            altered_assets = release_metadata()
            altered_assets["assets"].pop()
            with self.assertRaisesRegex(ValueError, "asset count"):
                orch.validate_release_metadata(altered_assets)

    def test_cli_fetch_and_download_use_real_path_with_offline_network_substitutions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            payload = b"controlled offline CLI asset"
            digest = hashlib.sha256(payload).hexdigest()
            name = "offline-test-asset"
            expected_assets = {name: (digest, len(payload))}
            release = release_metadata([{
                "name": name,
                "digest": "sha256:" + digest,
                "size": len(payload),
                "state": "uploaded",
                "browser_download_url": f"https://github.com/piperland/expensive-bench/releases/download/{orch.RELEASE_TAG}/{name}",
            }])
            tag_result = subprocess.CompletedProcess(
                args=["git", "ls-remote"], returncode=0,
                stdout=f"{orch.RELEASE_TARGET}\trefs/tags/{orch.RELEASE_TAG}\n", stderr="",
            )
            with mock.patch.object(orch, "EXPECTED_ASSETS", expected_assets), \
                    mock.patch.object(orch.urllib.request, "urlopen", side_effect=[
                        Response(json.dumps(release).encode()), Response(payload)
                    ]), \
                    mock.patch.object(orch.subprocess, "run", return_value=tag_result):
                metadata_path = root / "frontier13-evidence" / "artifacts" / "xiii-release.json"
                self.assertEqual(orch.main(["fetch-release", "--output", str(metadata_path)]), 0)
                output = root / "inputs" / name
                self.assertEqual(orch.main([
                    "download-asset", "--metadata", str(metadata_path),
                    "--sha256", digest, "--size", str(len(payload)),
                    "--output", str(output),
                ]), 0)
            self.assertEqual(json.loads(metadata_path.read_text(encoding="utf-8")), release)
            self.assertEqual(output.read_bytes(), payload)

    def test_digest_download_rejects_wrong_bytes_and_does_not_publish_partial_asset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            metadata_path = root / "release.json"
            metadata_path.write_text(json.dumps(release_metadata()), encoding="utf-8")
            digest, size = next(iter(orch.EXPECTED_ASSETS.values()))
            with self.assertRaisesRegex(ValueError, "do not match"):
                orch.download_asset_by_sha(
                    metadata_path, digest, size, root / "bad.bin",
                    opener=lambda _request, timeout: Response(b"wrong"),
                )
            self.assertFalse((root / "bad.bin").exists())

    def test_core_gate_binds_each_packages_fixtures_and_separate_serial_workspaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            doctor_dir = root / "doctors"
            write_doctor_receipts(doctor_dir)
            package_gnu, kernel_gnu, gnu_hashes = package_fixture(root, "gnu")
            package_musl, kernel_musl, musl_hashes = package_fixture(root, "musl")
            observations: list[tuple[str, str, str, int]] = []

            def fake_run_suite(executable, count, env, log):
                required = {"EXPENSIVE_TEST_KERNEL", "EXPENSIVE_TEST_INITRAMFS", "EXPENSIVE_TEST_DISK"}
                if not required.issubset(env):
                    pathlib.Path(log).write_text("fixture environment missing\n", encoding="utf-8")
                    return {"status": "FAIL", "expected": count, "exit_code": 1, "timed_out": False,
                            "log_overflow": False, "result_lines": []}
                target = "gnu" if "/gnu/" in str(executable).replace("\\", "/") else "musl"
                package = package_gnu if target == "gnu" else package_musl
                kernel = kernel_gnu if target == "gnu" else kernel_musl
                fixture_hashes = gnu_hashes if target == "gnu" else musl_hashes
                self.assertEqual(pathlib.Path(env["EXPENSIVE_TEST_KERNEL"]), kernel.resolve())
                self.assertEqual(pathlib.Path(env["EXPENSIVE_TEST_INITRAMFS"]), (package / "initramfs.cpio.gz").resolve())
                self.assertEqual(pathlib.Path(env["EXPENSIVE_TEST_DISK"]), (package / "disk.ext4").resolve())
                self.assertEqual(orch.sha256_file(pathlib.Path(env["EXPENSIVE_TEST_INITRAMFS"])), fixture_hashes["initramfs.cpio.gz"])
                self.assertEqual(orch.sha256_file(pathlib.Path(env["EXPENSIVE_TEST_DISK"])), fixture_hashes["disk.ext4"])
                self.assertEqual(env["PATH"], "/usr/bin:/bin")
                self.assertTrue(pathlib.Path(env["TMPDIR"]).is_dir())
                self.assertEqual(env["HOME"], env["TMPDIR"])
                observations.append((target, pathlib.Path(env["EXPENSIVE_TEST_INITRAMFS"]).name,
                                     pathlib.Path(env["TMPDIR"]).name, count))
                pathlib.Path(log).write_text(f"fake suite count={count}\n", encoding="utf-8")
                return {"status": "PASS", "expected": count, "exit_code": 0, "timed_out": False,
                        "log_overflow": False, "result_lines": [("ok", str(count), "0", "0")]}

            legacy_result = fake_run_suite(package_gnu / "kvm_integration", 12, {}, root / "legacy-red.log")
            self.assertEqual(legacy_result["status"], "FAIL", "old invocation omitted fixture bindings")
            gnu_bins = {n: orch.sha256_file(package_gnu / n) for n in ("expensive", "kvm_integration", "adversarial", "vertical_slice")}
            musl_bins = {n: orch.sha256_file(package_musl / n) for n in ("expensive", "kvm_integration", "adversarial", "vertical_slice")}
            with mock.patch.object(orch, "QUALIFICATION_KERNEL_SHA256", orch.sha256_file(kernel_gnu)), \
                    mock.patch.dict(orch.FIXTURE_SHA256, gnu_hashes), \
                    mock.patch.dict(orch.TARGET_BINARY_SHA256, {"gnu": gnu_bins, "musl": musl_bins}):
                result_gnu = orch.run_core_target(
                    package_gnu, kernel_gnu, root / "out-gnu", "gnu", doctor_dir, fake_run_suite
                )
            with mock.patch.object(orch, "QUALIFICATION_KERNEL_SHA256", orch.sha256_file(kernel_musl)), \
                    mock.patch.dict(orch.FIXTURE_SHA256, musl_hashes), \
                    mock.patch.dict(orch.TARGET_BINARY_SHA256, {"gnu": gnu_bins, "musl": musl_bins}):
                result_musl = orch.run_core_target(
                    package_musl, kernel_musl, root / "out-musl", "musl", doctor_dir, fake_run_suite
                )
            self.assertEqual((result_gnu["status"], result_musl["status"]), ("PASS", "PASS"))
            self.assertEqual([row[3] for row in observations], [12, 5, 6, 12, 5, 6])
            gnu_workspaces = {row[2] for row in observations[:3]}
            musl_workspaces = {row[2] for row in observations[3:]}
            self.assertTrue(gnu_workspaces.isdisjoint(musl_workspaces))
            self.assertEqual(len(list((root / "out-gnu").glob("*.log"))), 3)
            self.assertEqual(len(list((root / "out-musl").glob("*.log"))), 3)

    def test_core_gate_rejects_bad_kernel_fixture_or_doctor_and_failed_suite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            package, kernel, hashes = package_fixture(root, "gnu")
            doctor_dir = root / "doctors"
            write_doctor_receipts(doctor_dir)
            fake = lambda *_args: self.fail("suite must not run after a mandatory preflight mismatch")
            with mock.patch.object(orch, "QUALIFICATION_KERNEL_SHA256", "f" * 64), \
                    mock.patch.dict(orch.FIXTURE_SHA256, hashes):
                with self.assertRaisesRegex(ValueError, "kernel digest mismatch"):
                    orch.run_core_target(package, kernel, root / "bad-kernel-out", "gnu", doctor_dir, fake)
            with mock.patch.object(orch, "QUALIFICATION_KERNEL_SHA256", orch.sha256_file(kernel)), \
                    mock.patch.dict(orch.FIXTURE_SHA256, {**hashes, "disk.ext4": "0" * 64}):
                with self.assertRaisesRegex(ValueError, "fixture mismatch"):
                    orch.run_core_target(package, kernel, root / "bad-fixture-out", "gnu", doctor_dir, fake)
            (doctor_dir / "musl-expensive-doctor-status.txt").write_text(
                "target=musl\nexit_code=1\nstatus=FAILED\n", encoding="utf-8"
            )
            gnu_bins = {n: orch.sha256_file(package / n) for n in ("expensive", "kvm_integration", "adversarial", "vertical_slice")}
            with mock.patch.object(orch, "QUALIFICATION_KERNEL_SHA256", orch.sha256_file(kernel)), \
                    mock.patch.dict(orch.FIXTURE_SHA256, hashes), \
                    mock.patch.dict(orch.TARGET_BINARY_SHA256, {"gnu": gnu_bins}):
                with self.assertRaisesRegex(ValueError, "doctor preflight"):
                    orch.run_core_target(package, kernel, root / "bad-doctor-out", "gnu", doctor_dir, fake)

            (doctor_dir / "musl-expensive-doctor-status.txt").write_text(
                "target=musl\nexit_code=0\nstatus=PASS\n", encoding="utf-8"
            )
            def failed_suite(_executable, count, _env, log):
                pathlib.Path(log).write_text("controlled failed suite\n", encoding="utf-8")
                return {"status": "FAIL", "expected": count, "exit_code": 1, "timed_out": False,
                        "log_overflow": False, "result_lines": [("FAILED", str(count), "1", "0")]}
            with mock.patch.object(orch, "QUALIFICATION_KERNEL_SHA256", orch.sha256_file(kernel)), \
                    mock.patch.dict(orch.FIXTURE_SHA256, hashes), \
                    mock.patch.dict(orch.TARGET_BINARY_SHA256, {"gnu": gnu_bins}):
                result = orch.run_core_target(package, kernel, root / "failed-suite", "gnu", doctor_dir, failed_suite)
            self.assertEqual(result["status"], "FAILED")

    def test_fixture_builder_invocation_and_checksum_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            disk = root / "inputs" / "agent.ext4"
            disk.parent.mkdir()
            evidence = root / "fixture-evidence"
            fake_builder = root / "offline_fixture_builder.py"
            fake_builder.write_text(
                "import hashlib,pathlib,sys\n"
                "disk=pathlib.Path(sys.argv[1]); evidence=pathlib.Path(sys.argv[2])\n"
                "evidence.mkdir(); disk.write_bytes(b'controlled fixture bytes')\n"
                "sha=hashlib.sha256(disk.read_bytes()).hexdigest()\n"
                "(evidence/'fixture.sha256').write_text(f'{sha}  {disk}\\n')\n"
                "print('OFFLINE_FIXTURE_BUILDER_PASS')\n",
                encoding="utf-8",
            )
            result = orch.run_fixture_build(
                pathlib.Path(__file__), disk, evidence, root / "fixture-build.log",
                command_prefix=[sys.executable, str(fake_builder)],
            )
            self.assertEqual(result["status"], "PASS")
            self.assertIn("OFFLINE_FIXTURE_BUILDER_PASS", (root / "fixture-build.log").read_text())
            self.assertIn("checksum_verification=PASS", (evidence / "fixture-checksum-verification.log").read_text())

    def test_fixture_builder_wrong_or_missing_checksum_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            disk = root / "inputs" / "agent.ext4"
            disk.parent.mkdir()
            evidence = root / "fixture-evidence"
            fake_builder = root / "bad_fixture_builder.py"
            fake_builder.write_text(
                "import pathlib,sys\n"
                "disk=pathlib.Path(sys.argv[1]); evidence=pathlib.Path(sys.argv[2])\n"
                "evidence.mkdir(); disk.write_bytes(b'fixture')\n"
                "(evidence/'fixture.sha256').write_text('" + "0" * 64 + "  ' + str(disk) + '\\n')\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "does not bind"):
                orch.run_fixture_build(
                    pathlib.Path(__file__), disk, evidence, root / "fixture-build.log",
                    command_prefix=[sys.executable, str(fake_builder)],
                )

    def test_terminal_writer_survives_checkout_cleanup_and_distinguishes_unattempted_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "frontier13-evidence"
            # Model checkout cleaning out pre-checkout evidence; the always-run writer owns recovery.
            precheckout = root / "preflight"
            precheckout.mkdir(parents=True)
            shutil.rmtree(root)
            outcomes = {name: "success" for name in orch.GATE_NAMES}
            outcomes["artifacts"] = "failure"
            stages = {"stage1": "skipped", "primary": "skipped", "diagnostic": "skipped"}
            result = orch.write_terminal_receipts(root, outcomes, stages)
            self.assertEqual(result["qualification_status"], "INCOMPLETE_OR_INVALID")
            self.assertTrue((root / "terminal" / "qualification-status.txt").is_file())
            self.assertEqual(result["gates"]["artifacts"], "FAILED")
            self.assertEqual(result["stages"]["stage1"]["status"], "UNATTEMPTED")
            self.assertEqual(result["stages"]["stage1"]["unattempted_trials"], 3)
            self.assertFalse((root / "stage1").exists(), "terminal writer must not pre-create runner-owned stage output")
            self.assertFalse((root / "stage2-primary").exists())
            self.assertFalse((root / "stage3-diagnostics").exists())

    def test_terminal_writer_does_not_count_unattempted_trials_as_failures(self) -> None:
        from test_frontier13 import make_bundle

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "frontier13-evidence"
            stage1 = root / "stage1"
            stage1.mkdir(parents=True)
            bundle = make_bundle("stage1")
            bundle["trials"][0]["status"] = "UNATTEMPTED"
            bundle["trials"][0]["trial_execution_state"] = "UNATTEMPTED"
            (stage1 / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")

            result = orch.write_terminal_receipts(
                root,
                {name: "success" for name in orch.GATE_NAMES},
                {"stage1": "success", "primary": "skipped", "diagnostic": "skipped"},
            )

            row = result["stages"]["stage1"]
            self.assertEqual(row["attempted_trials"], 2)
            self.assertEqual(row["unattempted_trials"], 1)
            self.assertEqual(row["failed_trials"], 0)
            self.assertEqual(row["qualification"], "NOT_ESTABLISHED")

    def test_terminal_writer_rejects_incomplete_or_failed_sessions_and_qualifies_complete_bundles(self) -> None:
        from test_frontier13 import make_bundle

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "frontier13-evidence"
            gates = {name: "success" for name in orch.GATE_NAMES}
            outcomes = {"stage1": "success", "primary": "success", "diagnostic": "success"}
            for stage, bundle_stage in (("stage1", "stage1"), ("primary", "primary"), ("diagnostic", "diagnostic")):
                outdir = root / {"stage1": "stage1", "primary": "stage2-primary", "diagnostic": "stage3-diagnostics"}[stage]
                outdir.mkdir(parents=True)
                bundle = make_bundle(bundle_stage)
                if stage == "primary":
                    bundle["session_status"] = "IN_PROGRESS"
                (outdir / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
            result = orch.write_terminal_receipts(root, gates, outcomes)
            self.assertEqual(result["stages"]["stage1"]["qualification"], "QUALIFIED")
            self.assertEqual(result["stages"]["primary"]["qualification"], "NOT_ESTABLISHED")
            self.assertEqual(result["stages"]["primary"]["validation"], "FAILED")
            self.assertEqual(result["stages"]["diagnostic"]["qualification"], "QUALIFIED")
            self.assertEqual(result["qualification_status"], "INCOMPLETE_OR_INVALID")

            for stage, bundle_stage in (("stage1", "stage1"), ("primary", "primary"), ("diagnostic", "diagnostic")):
                outdir = root / {"stage1": "stage1", "primary": "stage2-primary", "diagnostic": "stage3-diagnostics"}[stage]
                (outdir / "bundle.json").write_text(json.dumps(make_bundle(bundle_stage)), encoding="utf-8")
            result = orch.write_terminal_receipts(root, gates, outcomes)
            self.assertEqual(result["qualification_status"], "ALL_STAGES_VALID")
            self.assertEqual([result["stages"][s]["attempted_trials"] for s in ("stage1", "primary", "diagnostic")], [3, 54, 9])


if __name__ == "__main__":
    unittest.main(verbosity=2)
