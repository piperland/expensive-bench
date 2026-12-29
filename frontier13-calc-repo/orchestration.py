#!/usr/bin/env python3
"""Fail-closed orchestration helpers for Frontier XIII.1 hardware qualification."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable, Sequence

REPOSITORY = "piperland/expensive-bench"
RELEASE_TAG = "qualification-xiii.1-dab86576"
RELEASE_TARGET = "f092d133a403de5e9db21d8d6b55717f916bcb09"
RELEASE_API_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/tags/{RELEASE_TAG}"
TAG_URL = "https://github.com/piperland/expensive-bench.git"
EXPECTED_ASSETS = {
    "coding_agent_eval-optimized": (
        "e1c15097bb470731621f1fe950b148db17d9fb56ccc62c4de147d8cecf488ac6", 1260648
    ),
    "coding_agent_eval-profiling-only": (
        "72e29711df9d0f22d5e4fd170fd50f493b6848814bb52357ae9f22546d730ebd", 1003960
    ),
    "expensive-kvm-qualification-x86_64-no-kernel.tar.gz": (
        "94b1134640a209143d0dd16b402128a6e8c3e800772042304853b3e578102a7c", 2937805
    ),
    "expensive-kvm-qualification-x86_64-musl-no-kernel.tar.gz": (
        "5fe0757b0f79f4fe34fcd8d9b7206d21e8b44ff26a46d2ab07a3c58fdc748092", 3205268
    ),
}
ENGINE_COMMIT = "dab8657660b73e9d647eea1b1bff23207baa7531"
ENGINE_TREE = "c657b14f485c16a4cccc17bd123b63c5f877e9dd"
QUALIFICATION_KERNEL_SHA256 = "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2"
FIXTURE_SHA256 = {
    "initramfs.cpio.gz": "1b66f9750c63f11d3eda4a59128413af92c955684b14b95e6c9a306332445494",
    "disk.ext4": "f636ad177d2436b4c1f375a40a8bb63e6117d523dacd7aeba59e53ac39465ab4",
}
CORE_SUITES = {"kvm_integration": 12, "adversarial": 5, "vertical_slice": 6}
EXPECTED_PACKAGE_FILES = {
    *CORE_SUITES, "initramfs.cpio.gz", "disk.ext4", "expensive"
}
STAGE_PLAN = {
    "stage1": ("frontier13-evidence/stage1", 3),
    "primary": ("frontier13-evidence/stage2-primary", 54),
    "diagnostic": ("frontier13-evidence/stage3-diagnostics", 9),
}
GATE_NAMES = (
    "checkout", "evidence_init", "kvm", "regression", "cgroup", "artifacts",
    "doctor_preflight", "core_tests", "fixture"
)


def sha256_file(path: pathlib.Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_release_metadata(release: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(release, dict):
        raise ValueError("release metadata must be a JSON object")
    if (release.get("tag_name") != RELEASE_TAG or release.get("draft") is not False
            or release.get("prerelease") is not True
            or release.get("target_commitish") != RELEASE_TARGET):
        raise ValueError("release tag, target commit, draft, or prerelease identity mismatch")
    assets = release.get("assets")
    if not isinstance(assets, list) or len(assets) != len(EXPECTED_ASSETS):
        raise ValueError("release asset count mismatch")
    by_name: dict[str, dict[str, Any]] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            raise ValueError("release asset entry is not an object")
        name = asset.get("name")
        if not isinstance(name, str) or name in by_name:
            raise ValueError("release asset names are missing or duplicated")
        by_name[name] = asset
    if set(by_name) != set(EXPECTED_ASSETS):
        raise ValueError("release asset membership mismatch")
    for name, (expected_sha, expected_size) in EXPECTED_ASSETS.items():
        asset = by_name[name]
        url = asset.get("browser_download_url")
        parsed = urllib.parse.urlparse(url if isinstance(url, str) else "")
        if (asset.get("digest") != "sha256:" + expected_sha
                or type(asset.get("size")) is not int or asset["size"] != expected_size
                or asset.get("state") != "uploaded"
                or parsed.scheme != "https" or parsed.netloc != "github.com"):
            raise ValueError(f"release metadata mismatch for {name}")
    return by_name


def verify_tag_target(lines: str, expected_commit: str = RELEASE_TARGET) -> None:
    direct_ref = f"refs/tags/{RELEASE_TAG}"
    peeled_ref = direct_ref + "^{}"
    refs: dict[str, str] = {}
    for line in lines.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1] in {direct_ref, peeled_ref}:
            if fields[1] in refs:
                raise ValueError("duplicate release tag ref in remote response")
            refs[fields[1]] = fields[0]
    resolved = refs.get(peeled_ref, refs.get(direct_ref))
    if resolved != expected_commit:
        raise ValueError("existing release tag does not resolve to the authorized benchmark commit")


def fetch_release_metadata(
    destination: pathlib.Path,
    opener: Callable[..., Any] | None = None,
    tag_lookup: Callable[[], str] | None = None,
) -> dict[str, Any]:
    destination = pathlib.Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(
        RELEASE_API_URL,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "expensive-xiii1-qualifier"},
    )
    open_url = opener or urllib.request.urlopen
    with open_url(request, timeout=30) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("release metadata response exceeds size limit")
    # Preserve the exact response before validation so mismatches remain inspectable.
    with destination.open("xb") as stream:
        stream.write(raw)
    release = json.loads(raw.decode("utf-8"))
    validate_release_metadata(release)
    if tag_lookup is None:
        result = subprocess.run(
            ["git", "ls-remote", "--tags", TAG_URL,
             f"refs/tags/{RELEASE_TAG}", f"refs/tags/{RELEASE_TAG}^{{}}"],
            check=True, capture_output=True, text=True, timeout=30,
        )
        tag_lines = result.stdout
    else:
        tag_lines = tag_lookup()
    verify_tag_target(tag_lines)
    return release


def load_release_metadata(path: pathlib.Path) -> dict[str, Any]:
    release = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    validate_release_metadata(release)
    return release


def download_asset_by_sha(
    metadata_path: pathlib.Path,
    sha256: str,
    size_bytes: int,
    destination: pathlib.Path,
    opener: Callable[..., Any] | None = None,
) -> pathlib.Path:
    release = load_release_metadata(metadata_path)
    matches = [a for a in release["assets"] if a.get("digest") == "sha256:" + sha256]
    if len(matches) != 1:
        raise ValueError("asset digest must identify exactly one published asset")
    asset = matches[0]
    expected = EXPECTED_ASSETS.get(asset["name"])
    if expected != (sha256, size_bytes) or asset["size"] != size_bytes:
        raise ValueError("requested asset identity does not match the pinned allowlist")
    request = urllib.request.Request(
        asset["browser_download_url"], headers={"User-Agent": "expensive-xiii1-qualifier"}
    )
    open_url = opener or urllib.request.urlopen
    chunks: list[bytes] = []
    total = 0
    with open_url(request, timeout=90) as response:
        while chunk := response.read(min(1024 * 1024, size_bytes - total + 1)):
            chunks.append(chunk)
            total += len(chunk)
            if total > size_bytes:
                raise ValueError(f"download exceeds pinned asset size: {asset['name']}")
    data = b"".join(chunks)
    if len(data) != size_bytes or hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError(f"downloaded bytes do not match release metadata: {asset['name']}")
    destination = pathlib.Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as stream:
        stream.write(data)
    return destination


def verify_elf_linkage(path: pathlib.Path, target: str) -> dict[str, Any]:
    path = pathlib.Path(path).resolve(strict=True)
    header = path.read_bytes()[:20]
    if (len(header) != 20 or header[:6] != b"\x7fELF\x02\x01"
            or header[16:18] != b"\x03\x00" or header[18:20] != b"\x3e\x00"):
        raise ValueError(f"not an x86-64 PIE ELF executable: {path}")
    program_headers = subprocess.check_output(["readelf", "-lW", str(path)], text=True)
    dynamic = subprocess.check_output(["readelf", "-dW", str(path)], text=True)
    has_interpreter = bool(re.search(r"^\s*INTERP\s", program_headers, re.M))
    has_needed = "(NEEDED)" in dynamic
    if target == "x86_64-unknown-linux-musl":
        if has_interpreter or has_needed:
            raise ValueError(f"musl executable is not static: {path}")
    elif target == "x86_64-unknown-linux-gnu":
        if not has_interpreter or not has_needed:
            raise ValueError(f"GNU executable is not dynamically linked: {path}")
    else:
        raise ValueError(f"unsupported ELF target: {target}")
    return {"path": str(path), "target": target, "interpreter": has_interpreter, "needed": has_needed}


def _read_kv_receipt(path: pathlib.Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def _default_suite_runner() -> Callable[..., dict[str, Any]]:
    bench = pathlib.Path(__file__).resolve().parents[1] / "bench"
    if str(bench) not in sys.path:
        sys.path.insert(0, str(bench))
    from qualify import run_suite
    return run_suite


def run_core_target(
    package_dir: pathlib.Path,
    kernel: pathlib.Path,
    output_dir: pathlib.Path,
    target: str,
    doctor_status_dir: pathlib.Path,
    suite_runner: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if target not in {"gnu", "musl"}:
        raise ValueError("target must be gnu or musl")
    package_dir = pathlib.Path(package_dir).resolve(strict=True)
    kernel = pathlib.Path(kernel).resolve(strict=True)
    doctor_status_dir = pathlib.Path(doctor_status_dir).resolve(strict=True)
    output_dir = pathlib.Path(output_dir)
    if sha256_file(kernel) != QUALIFICATION_KERNEL_SHA256:
        raise ValueError("qualification kernel digest mismatch")
    manifest = json.loads((package_dir / "manifest.json").read_text(encoding="utf-8"))
    expected_target = "x86_64-unknown-linux-gnu" if target == "gnu" else "x86_64-unknown-linux-musl"
    if (manifest.get("commit") != ENGINE_COMMIT or manifest.get("tree") != ENGINE_TREE
            or manifest.get("target") != expected_target
            or manifest.get("omitted_vmlinux_sha256") != QUALIFICATION_KERNEL_SHA256
            or set(manifest.get("files", {})) != EXPECTED_PACKAGE_FILES):
        raise ValueError(f"{target} package identity or member manifest mismatch")
    for name, expected_hash in FIXTURE_SHA256.items():
        fixture = package_dir / name
        if not fixture.is_file() or sha256_file(fixture) != expected_hash:
            raise ValueError(f"{target} package fixture mismatch: {name}")
        if manifest["files"].get(name, {}).get("sha256") != expected_hash:
            raise ValueError(f"{target} package fixture manifest mismatch: {name}")
    for name in CORE_SUITES:
        binary = package_dir / name
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError(f"{target} qualification test executable is missing or not executable: {name}")
    for doctor_target in ("gnu", "musl"):
        receipt = _read_kv_receipt(doctor_status_dir / f"{doctor_target}-expensive-doctor-status.txt")
        if (receipt.get("target") != doctor_target or receipt.get("status") != "PASS"
                or receipt.get("exit_code") != "0"):
            raise ValueError(f"{doctor_target} doctor preflight is not qualified")

    output_dir.mkdir(parents=True, exist_ok=False)
    run_suite = suite_runner or _default_suite_runner()
    with tempfile.TemporaryDirectory(prefix=f"frontier13-core-{target}-") as workspace_name:
        workspace = pathlib.Path(workspace_name).resolve()
        env = {
            **os.environ,
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "HOME": str(workspace),
            "TMPDIR": str(workspace),
            "EXPENSIVE_TEST_KERNEL": str(kernel),
            "EXPENSIVE_TEST_INITRAMFS": str((package_dir / "initramfs.cpio.gz").resolve()),
            "EXPENSIVE_TEST_DISK": str((package_dir / "disk.ext4").resolve()),
        }
        result: dict[str, Any] = {
            "target": target,
            "engine_commit": ENGINE_COMMIT,
            "tree": ENGINE_TREE,
            "kernel_sha256": QUALIFICATION_KERNEL_SHA256,
            "fixture_sha256": dict(FIXTURE_SHA256),
            "environment": {k: env[k] for k in (
                "EXPENSIVE_TEST_KERNEL", "EXPENSIVE_TEST_INITRAMFS", "EXPENSIVE_TEST_DISK"
            )},
            "status": "IN_PROGRESS",
            "expected_total": sum(CORE_SUITES.values()),
            "suites": {},
        }
        _write_json(output_dir / "qualification.json", result)
        passed = True
        for name, count in CORE_SUITES.items():
            suite_result = run_suite(
                package_dir / name, count, env, output_dir / f"{name}.log"
            )
            result["suites"][name] = suite_result
            exact_result = (
                suite_result.get("status") == "PASS"
                and suite_result.get("expected") == count
                and suite_result.get("exit_code") == 0
                and suite_result.get("timed_out") is False
                and suite_result.get("log_overflow") is False
                and suite_result.get("result_lines") == [("ok", str(count), "0", "0")]
            )
            passed = passed and exact_result
            _write_json(output_dir / "qualification.json", result)
        result["status"] = "PASS" if passed else "FAILED"
        _write_json(output_dir / "qualification.json", result)
    return result


def _write_json(path: pathlib.Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_fixture_build(
    script: pathlib.Path,
    disk: pathlib.Path,
    evidence_dir: pathlib.Path,
    log_path: pathlib.Path,
    command_prefix: Sequence[str] | None = None,
    process_runner: Callable[..., Any] = subprocess.run,
) -> dict[str, str]:
    script = pathlib.Path(script).resolve(strict=True)
    disk = pathlib.Path(disk)
    evidence_dir = pathlib.Path(evidence_dir)
    log_path = pathlib.Path(log_path)
    if disk.exists() or evidence_dir.exists():
        raise FileExistsError("fixture builder inputs or evidence destination already exist")
    command = list(command_prefix or ["bash", str(script)]) + [str(disk), str(evidence_dir)]
    completed = process_runner(command, capture_output=True, text=True, check=False)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(f"fixture builder failed with exit code {completed.returncode}")
    checksum_file = evidence_dir / "fixture.sha256"
    if not disk.is_file() or not checksum_file.is_file():
        raise ValueError("fixture builder omitted disk or checksum receipt")
    rows = checksum_file.read_text(encoding="utf-8").splitlines()
    if len(rows) != 1 or "  " not in rows[0]:
        raise ValueError("fixture checksum receipt must contain one sha256sum record")
    declared_sha, declared_path = rows[0].split("  ", 1)
    actual_sha = sha256_file(disk)
    if (declared_path != str(disk) or not re.fullmatch(r"[0-9a-f]{64}", declared_sha)
            or declared_sha != actual_sha):
        raise ValueError("fixture checksum receipt does not bind the built disk")
    verification = (
        f"fixture_path={disk}\nfixture_sha256_expected={declared_sha}\n"
        f"fixture_sha256_actual={actual_sha}\nchecksum_verification=PASS\n"
    )
    (evidence_dir / "fixture-checksum-verification.log").write_text(verification, encoding="utf-8")
    (evidence_dir / "fixture-checksums.txt").write_text(
        f"{actual_sha}  {disk}\n{sha256_file(checksum_file)}  {checksum_file}\n", encoding="utf-8"
    )
    return {"disk": str(disk.resolve()), "sha256": actual_sha, "status": "PASS"}


def _step_status(outcome: str) -> str:
    return {
        "success": "PASSED", "failure": "FAILED", "cancelled": "CANCELLED",
        "skipped": "SKIPPED", "": "UNATTEMPTED", "not-run": "UNATTEMPTED",
    }.get(outcome, "UNKNOWN")


def write_terminal_receipts(
    evidence_root: pathlib.Path,
    gate_outcomes: dict[str, str],
    stage_outcomes: dict[str, str],
) -> dict[str, Any]:
    evidence_root = pathlib.Path(evidence_root)
    terminal = evidence_root / "terminal"
    terminal.mkdir(parents=True, exist_ok=True)
    write_errors: list[str] = []
    gates: dict[str, str] = {}
    for name in GATE_NAMES:
        outcome = gate_outcomes.get(name, "")
        gates[name] = _step_status(outcome)
        text = f"gate={name}\nworkflow_step_outcome={outcome or 'not-run'}\nstatus={gates[name]}\n"
        try:
            (terminal / f"gate-{name}.txt").write_text(text, encoding="utf-8")
        except OSError as exc:
            write_errors.append(f"gate-{name}: {exc}")

    stages: dict[str, Any] = {}
    for name, (relative_outdir, planned) in STAGE_PLAN.items():
        outcome = stage_outcomes.get(name, "")
        outdir = evidence_root / pathlib.Path(relative_outdir).relative_to("frontier13-evidence")
        bundle_path = outdir / "bundle.json"
        row: dict[str, Any] = {
            "workflow_step_outcome": outcome or "not-run",
            "planned_trials": planned,
            "attempted_trials": 0,
            "unattempted_trials": planned,
            "failed_trials": 0,
            "validation": "NOT_RUN",
            "qualification": "NOT_ESTABLISHED",
        }
        if bundle_path.is_file():
            try:
                bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
                trials = bundle.get("trials", []) if isinstance(bundle, dict) else []
                attempted = [
                    t for t in trials
                    if isinstance(t, dict) and t.get("trial_execution_state") != "UNATTEMPTED"
                ]
                failed_trials = [
                    t for t in attempted if t.get("status") != "COMPLETED"
                ]
                row["attempted_trials"] = len(attempted)
                row["unattempted_trials"] = max(0, planned - len(attempted))
                row["failed_trials"] = len(failed_trials)
                from three_arm_contract import validate_three_arm_bundle
                report = validate_three_arm_bundle(bundle)
                row["validation"] = "PASS" if report.get("valid") else "FAILED"
                _write_json(terminal / f"{name}-validation.json", report)
                expected_stage = {"stage1": "stage1", "primary": "primary", "diagnostic": "diagnostic"}[name]
                if (outcome == "success" and report.get("valid") is True
                        and bundle.get("qualification_stage") == expected_stage
                        and bundle.get("session_status") == "FINISHED"
                        and len(trials) == planned and not failed_trials):
                    row["qualification"] = "QUALIFIED"
                else:
                    row["qualification"] = "NOT_ESTABLISHED"
            except Exception as exc:
                row["validation"] = "FAILED"
                row["validation_error"] = f"{type(exc).__name__}: {exc}"
        if row["qualification"] != "QUALIFIED":
            if outcome in {"failure", "cancelled"} or (outcome == "success" and not bundle_path.is_file()):
                row["status"] = "FAILED"
            elif outcome == "skipped" or not outcome:
                row["status"] = "UNATTEMPTED"
            else:
                row["status"] = "INCOMPLETE"
        else:
            row["status"] = "PASSED"
        stages[name] = row
        text = "\n".join(f"{key}={value}" for key, value in row.items()) + "\n"
        try:
            (terminal / f"stage-{name}.txt").write_text(text, encoding="utf-8")
        except OSError as exc:
            write_errors.append(f"stage-{name}: {exc}")

    all_gates_passed = all(gates.get(name) == "PASSED" for name in GATE_NAMES)
    all_stages_passed = all(row["qualification"] == "QUALIFIED" for row in stages.values())
    overall = {
        "qualification_status": "ALL_STAGES_VALID" if all_gates_passed and all_stages_passed else "INCOMPLETE_OR_INVALID",
        "gates": gates,
        "stages": stages,
        "write_errors": write_errors,
    }
    try:
        _write_json(terminal / "qualification-status.json", overall)
        text_lines = [f"qualification_status={overall['qualification_status']}"]
        for name, status in gates.items():
            text_lines.append(f"gate_{name}={status}")
        for name, row in stages.items():
            text_lines.extend((f"stage_{name}={row['status']}",
                               f"stage_{name}_planned_trials={row['planned_trials']}",
                               f"stage_{name}_attempted_trials={row['attempted_trials']}",
                               f"stage_{name}_unattempted_trials={row['unattempted_trials']}"))
        if write_errors:
            text_lines.extend("receipt_write_error=" + error for error in write_errors)
        (terminal / "qualification-status.txt").write_text("\n".join(text_lines) + "\n", encoding="utf-8")
    except OSError as exc:
        write_errors.append(f"summary: {exc}")
        try:
            (terminal / "receipt-write-failure.txt").write_text("\n".join(write_errors) + "\n", encoding="utf-8")
        except OSError:
            pass
    return overall


def _gate_outcomes_from_env() -> dict[str, str]:
    env_names = {
        "checkout": "CHECKOUT_OUTCOME", "evidence_init": "EVIDENCE_INIT_OUTCOME",
        "kvm": "KVM_OUTCOME", "regression": "REGRESSION_OUTCOME", "cgroup": "CGROUP_OUTCOME",
        "artifacts": "ARTIFACTS_OUTCOME", "doctor_preflight": "DOCTOR_PREFLIGHT_OUTCOME",
        "core_tests": "CORE_TESTS_OUTCOME", "fixture": "FIXTURE_OUTCOME",
    }
    return {name: os.environ.get(env, "") for name, env in env_names.items()}


def _stage_outcomes_from_env() -> dict[str, str]:
    return {name: os.environ.get(f"{name.upper()}_OUTCOME", "") for name in STAGE_PLAN}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("fetch-release")
    fetch.add_argument("--output", type=pathlib.Path, required=True)
    download = commands.add_parser("download-asset")
    download.add_argument("--metadata", type=pathlib.Path, required=True)
    download.add_argument("--sha256", required=True)
    download.add_argument("--size", type=int, required=True)
    download.add_argument("--output", type=pathlib.Path, required=True)
    linkage = commands.add_parser("verify-linkage")
    linkage.add_argument("--binary", type=pathlib.Path, required=True)
    linkage.add_argument("--target", required=True)
    core = commands.add_parser("qualify-core")
    core.add_argument("--package", type=pathlib.Path, required=True)
    core.add_argument("--kernel", type=pathlib.Path, required=True)
    core.add_argument("--output", type=pathlib.Path, required=True)
    core.add_argument("--target", choices=("gnu", "musl"), required=True)
    core.add_argument("--doctor-status-dir", type=pathlib.Path, required=True)
    fixture = commands.add_parser("build-fixture")
    fixture.add_argument("--script", type=pathlib.Path, required=True)
    fixture.add_argument("--disk", type=pathlib.Path, required=True)
    fixture.add_argument("--evidence", type=pathlib.Path, required=True)
    fixture.add_argument("--log", type=pathlib.Path, required=True)
    commands.add_parser("write-terminal")
    args = parser.parse_args(argv)
    try:
        if args.command == "fetch-release":
            fetch_release_metadata(args.output)
            print(f"release_metadata=VERIFIED path={args.output}")
            return 0
        if args.command == "download-asset":
            download_asset_by_sha(args.metadata, args.sha256, args.size, args.output)
            print(f"asset=VERIFIED path={args.output} sha256={args.sha256} size={args.size}")
            return 0
        if args.command == "verify-linkage":
            print(json.dumps(verify_elf_linkage(args.binary, args.target), sort_keys=True))
            return 0
        if args.command == "qualify-core":
            result = run_core_target(args.package, args.kernel, args.output, args.target,
                                     args.doctor_status_dir)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["status"] == "PASS" else 1
        if args.command == "build-fixture":
            result = run_fixture_build(args.script, args.disk, args.evidence, args.log)
            print(json.dumps(result, sort_keys=True))
            return 0
        if args.command == "write-terminal":
            result = write_terminal_receipts(pathlib.Path("frontier13-evidence"),
                                             _gate_outcomes_from_env(), _stage_outcomes_from_env())
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["qualification_status"] == "ALL_STAGES_VALID" and not result["write_errors"] else 1
    except Exception as exc:
        print(f"orchestration_error={type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
