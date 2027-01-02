#!/usr/bin/env python3
"""Fail-closed orchestration helpers for Frontier XIV.1 hardware qualification."""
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
import tarfile
import tempfile
import urllib.parse
import urllib.request
from typing import Any, Callable, Sequence

_FRONTIER14_1_DIR = pathlib.Path(__file__).resolve().parents[1] / "frontier14_1"
if str(_FRONTIER14_1_DIR) not in sys.path:
    sys.path.insert(0, str(_FRONTIER14_1_DIR))

from study_identity import (  # noqa: E402
    ARCHIVE_NAMES,
    ARCHIVE_SHA256,
    BASELINE_ALLOWED_DOWNLOADS,
    BASELINE_EXPECTED_ASSETS,
    BASELINE_RELEASE_API_URL,
    BASELINE_RELEASE_TAG,
    BASELINE_RELEASE_TARGET,
    CORE_SUITES,
    DIAGNOSTIC_IDENTITIES,
    ENGINE_BRANCH,
    ENGINE_COMMIT,
    ENGINE_TREE,
    EXPECTED_ASSETS,
    FIXTURE_SHA256,
    KVM_HARDWARE_TESTS_EXPECTED_PER_TARGET,
    PARENT_FRONTIER_XIII_1_COMMIT,
    PARENT_FRONTIER_XIV_COMMIT,
    PRIMARY_IDENTITIES,
    QUALIFICATION_KERNEL_SHA256,
    QUALIFICATION_MANIFEST_REQUIRED_FIELDS,
    RELEASE_API_URL,
    RELEASE_TAG,
    RELEASE_TARGET,
    REPOSITORY,
    STUDY_CONTRACT_ID,
    STUDY_FRONTIER,
    TAG_URL,
    TARGET_BINARY_SHA256,
    load_authoritative_study_identity,
)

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


def _release_spec(role: str) -> tuple[str, str, str, dict[str, tuple[str, int]], dict[str, tuple[str, int]]]:
    if role == "candidate":
        return (
            RELEASE_TAG,
            RELEASE_TARGET,
            RELEASE_API_URL,
            EXPECTED_ASSETS,
            EXPECTED_ASSETS,
        )
    if role == "baseline":
        return (
            BASELINE_RELEASE_TAG,
            BASELINE_RELEASE_TARGET,
            BASELINE_RELEASE_API_URL,
            BASELINE_EXPECTED_ASSETS,
            BASELINE_ALLOWED_DOWNLOADS,
        )
    raise ValueError(f"unsupported release role: {role!r}")


def validate_release_metadata(release: dict[str, Any], *, role: str = "candidate") -> dict[str, dict[str, Any]]:
    release_tag, release_target, _api_url, expected_assets, _allowed = _release_spec(role)
    if not isinstance(release, dict):
        raise ValueError("release metadata must be a JSON object")
    if (release.get("tag_name") != release_tag or release.get("draft") is not False
            or release.get("prerelease") is not True
            or release.get("target_commitish") != release_target):
        raise ValueError("release tag, target commit, draft, or prerelease identity mismatch")
    assets = release.get("assets")
    if not isinstance(assets, list) or len(assets) != len(expected_assets):
        raise ValueError("release asset count mismatch")
    by_name: dict[str, dict[str, Any]] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            raise ValueError("release asset entry is not an object")
        name = asset.get("name")
        if not isinstance(name, str) or name in by_name:
            raise ValueError("release asset names are missing or duplicated")
        by_name[name] = asset
    if set(by_name) != set(expected_assets):
        raise ValueError("release asset membership mismatch")
    for name, (expected_sha, expected_size) in expected_assets.items():
        asset = by_name[name]
        url = asset.get("browser_download_url")
        parsed = urllib.parse.urlparse(url if isinstance(url, str) else "")
        if (asset.get("digest") != "sha256:" + expected_sha
                or type(asset.get("size")) is not int or asset["size"] != expected_size
                or asset.get("state") != "uploaded"
                or parsed.scheme != "https" or parsed.netloc != "github.com"):
            raise ValueError(f"release metadata mismatch for {name}")
    return by_name


def verify_tag_target(
    lines: str,
    expected_commit: str | None = None,
    *,
    role: str = "candidate",
) -> None:
    release_tag, release_target, _api_url, _expected, _allowed = _release_spec(role)
    target = expected_commit if expected_commit is not None else release_target
    direct_ref = f"refs/tags/{release_tag}"
    peeled_ref = direct_ref + "^{}"
    refs: dict[str, str] = {}
    for line in lines.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1] in {direct_ref, peeled_ref}:
            if fields[1] in refs:
                raise ValueError("duplicate release tag ref in remote response")
            refs[fields[1]] = fields[0]
    resolved = refs.get(peeled_ref, refs.get(direct_ref))
    if resolved != target:
        raise ValueError("existing release tag does not resolve to the authorized benchmark commit")


def fetch_release_metadata(
    destination: pathlib.Path,
    opener: Callable[..., Any] | None = None,
    tag_lookup: Callable[[], str] | None = None,
    *,
    role: str = "candidate",
) -> dict[str, Any]:
    release_tag, _release_target, api_url, _expected, _allowed = _release_spec(role)
    destination = pathlib.Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(
        api_url,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "expensive-xiv1-qualifier"},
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
    validate_release_metadata(release, role=role)
    if tag_lookup is None:
        result = subprocess.run(
            ["git", "ls-remote", "--tags", TAG_URL,
             f"refs/tags/{release_tag}", f"refs/tags/{release_tag}^{{}}"],
            check=True, capture_output=True, text=True, timeout=30,
        )
        tag_lines = result.stdout
    else:
        tag_lines = tag_lookup()
    verify_tag_target(tag_lines, role=role)
    return release


def load_release_metadata(path: pathlib.Path, *, role: str = "candidate") -> dict[str, Any]:
    release = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    validate_release_metadata(release, role=role)
    return release


def download_asset_by_sha(
    metadata_path: pathlib.Path,
    sha256: str,
    size_bytes: int,
    destination: pathlib.Path,
    opener: Callable[..., Any] | None = None,
    *,
    role: str = "candidate",
) -> pathlib.Path:
    _tag, _target, _url, _expected, allowed_downloads = _release_spec(role)
    release = load_release_metadata(metadata_path, role=role)
    matches = [a for a in release["assets"] if a.get("digest") == "sha256:" + sha256]
    if len(matches) != 1:
        raise ValueError("asset digest must identify exactly one published asset")
    asset = matches[0]
    expected = allowed_downloads.get(asset["name"])
    if expected != (sha256, size_bytes) or asset["size"] != size_bytes:
        raise ValueError(
            f"requested asset {asset['name']!r} is not permitted for role={role!r} "
            "or does not match the pinned allowlist"
        )
    request = urllib.request.Request(
        asset["browser_download_url"], headers={"User-Agent": "expensive-xiv1-qualifier"}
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


def validate_qualification_manifest(
    manifest: dict[str, Any],
    *,
    target: str,
    check_archive_name: bool = True,
) -> None:
    if target not in {"gnu", "musl"}:
        raise ValueError(f"unsupported qualification target: {target!r}")
    expected_triple = "x86_64-unknown-linux-gnu" if target == "gnu" else "x86_64-unknown-linux-musl"
    if not isinstance(manifest, dict):
        raise ValueError("qualification manifest must be a JSON object")
    if set(manifest) != QUALIFICATION_MANIFEST_REQUIRED_FIELDS:
        raise ValueError(
            f"unexpected qualification manifest schema: got {sorted(manifest)}, "
            f"expected {sorted(QUALIFICATION_MANIFEST_REQUIRED_FIELDS)}"
        )
    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise ValueError("unexpected qualification manifest schema_version")
    if check_archive_name and manifest.get("archive") != ARCHIVE_NAMES[target]:
        raise ValueError(
            f"qualification archive name mismatch: {manifest.get('archive')!r} != {ARCHIVE_NAMES[target]!r}"
        )
    if (manifest.get("kind") != "kvm-qualification-suite-no-kernel"
            or manifest.get("frontier") != STUDY_FRONTIER
            or manifest.get("target") != expected_triple
            or manifest.get("commit") != ENGINE_COMMIT
            or manifest.get("tree") != ENGINE_TREE
            or manifest.get("branch") != ENGINE_BRANCH
            or manifest.get("parent_frontier_xiii_1_commit") != PARENT_FRONTIER_XIII_1_COMMIT
            or manifest.get("parent_frontier_xiv_commit") != PARENT_FRONTIER_XIV_COMMIT
            or manifest.get("kvm_hardware_tests_expected") != KVM_HARDWARE_TESTS_EXPECTED_PER_TARGET
            or manifest.get("omitted_vmlinux_sha256") != QUALIFICATION_KERNEL_SHA256):
        raise ValueError(f"{target} qualification manifest identity/source/target mismatch")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != EXPECTED_PACKAGE_FILES:
        raise ValueError(f"{target} qualification manifest file set mismatch")


def extract_qualification_archive(
    archive: pathlib.Path,
    expected_archive_sha: str,
    target: str,
    destination: pathlib.Path,
    *,
    verify_linkage_fn: Callable[[pathlib.Path, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if target not in {"gnu", "musl"}:
        raise ValueError("target must be gnu or musl")
    expected_triple = "x86_64-unknown-linux-gnu" if target == "gnu" else "x86_64-unknown-linux-musl"
    pinned_archive_sha = ARCHIVE_SHA256[target]
    if expected_archive_sha != pinned_archive_sha:
        raise ValueError(
            f"requested archive SHA-256 {expected_archive_sha} does not match pinned "
            f"Frontier {STUDY_FRONTIER} {target} archive {pinned_archive_sha}"
        )
    archive = pathlib.Path(archive)
    actual_archive_sha = sha256_file(archive)
    if actual_archive_sha != pinned_archive_sha:
        raise ValueError(f"archive digest mismatch: {archive} ({actual_archive_sha} != {pinned_archive_sha})")

    destination = pathlib.Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    seen: set[str] = set()
    allowed = EXPECTED_PACKAGE_FILES | {"manifest.json"}
    with tarfile.open(archive, "r|gz") as source:
        for member in source:
            cap = 131072 if member.name == "manifest.json" else 32 * 1024 * 1024
            if (member.name not in allowed or member.name in seen or not member.isfile()
                    or not 0 < member.size <= cap):
                raise ValueError(f"invalid qualification archive member: {member.name}")
            incoming = source.extractfile(member)
            if incoming is None:
                raise ValueError(f"unreadable archive member: {member.name}")
            output = destination / member.name
            with incoming, output.open("xb") as outgoing:
                shutil.copyfileobj(incoming, outgoing, 1024 * 1024)
            seen.add(member.name)
    if seen != allowed:
        raise ValueError(f"qualification archive member set mismatch: {sorted(seen)}")

    manifest = json.loads((destination / "manifest.json").read_text(encoding="utf-8"))
    validate_qualification_manifest(manifest, target=target, check_archive_name=True)

    for name, expected_digest in FIXTURE_SHA256.items():
        if manifest["files"][name].get("sha256") != expected_digest:
            raise ValueError(f"fixture identity mismatch in manifest: {name}")
    for name, expected_digest in TARGET_BINARY_SHA256[target].items():
        if manifest["files"][name].get("sha256") != expected_digest:
            raise ValueError(f"Frontier {STUDY_FRONTIER} {target} binary identity mismatch in manifest: {name}")

    for name in sorted(EXPECTED_PACKAGE_FILES):
        metadata = manifest["files"][name]
        path = destination / name
        if (set(metadata) != {"sha256", "size_bytes"}
                or type(metadata["size_bytes"]) is not int
                or not re.fullmatch(r"[0-9a-f]{64}", metadata["sha256"])):
            raise ValueError(f"invalid manifest metadata for {name}")
        if metadata["size_bytes"] != path.stat().st_size:
            raise ValueError(f"manifest size mismatch for {name}")
        digest = sha256_file(path)
        if metadata["sha256"] != digest:
            raise ValueError(f"manifest SHA-256 mismatch for {name}")

    linkage_checker = verify_linkage_fn or verify_elf_linkage
    for name in ("kvm_integration", "adversarial", "vertical_slice", "expensive"):
        binary = destination / name
        linkage_checker(binary, expected_triple)
        binary.chmod(0o755)

    return {
        "archive": str(archive),
        "archive_sha256": actual_archive_sha,
        "target": expected_triple,
        "frontier": STUDY_FRONTIER,
        "commit": ENGINE_COMMIT,
        "tree": ENGINE_TREE,
        "files": sorted(EXPECTED_PACKAGE_FILES),
        "manifest": manifest,
    }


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
    validate_qualification_manifest(manifest, target=target, check_archive_name=False)
    for name, expected_hash in FIXTURE_SHA256.items():
        fixture = package_dir / name
        if not fixture.is_file() or sha256_file(fixture) != expected_hash:
            raise ValueError(f"{target} package fixture mismatch: {name}")
        if manifest["files"].get(name, {}).get("sha256") != expected_hash:
            raise ValueError(f"{target} package fixture manifest mismatch: {name}")
    for name, expected_hash in TARGET_BINARY_SHA256[target].items():
        binary = package_dir / name
        if not binary.is_file():
            raise ValueError(f"{target} qualification executable is missing: {name}")
        actual_hash = sha256_file(binary)
        if actual_hash != expected_hash or manifest["files"].get(name, {}).get("sha256") != expected_hash:
            raise ValueError(f"{target} package binary digest mismatch for {name}")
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
    with tempfile.TemporaryDirectory(prefix=f"frontier14-1-core-{target}-") as workspace_name:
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
            "study_frontier": STUDY_FRONTIER,
            "study_contract_id": STUDY_CONTRACT_ID,
            "target": target,
            "engine_commit": ENGINE_COMMIT,
            "tree": ENGINE_TREE,
            "kernel_sha256": QUALIFICATION_KERNEL_SHA256,
            "fixture_sha256": dict(FIXTURE_SHA256),
            "binary_sha256": dict(TARGET_BINARY_SHA256[target]),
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
    frozen = load_authoritative_study_identity()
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

    # Independently verify core qualification receipts against frozen XIV.1 identity if present.
    core_identity_errors: list[str] = []
    for target in ("gnu", "musl"):
        core_receipt_path = evidence_root / "preflight" / f"core-{target}" / "qualification.json"
        if core_receipt_path.is_file():
            try:
                core_doc = json.loads(core_receipt_path.read_text(encoding="utf-8"))
                if (core_doc.get("engine_commit") != frozen["engine_commit"]
                        or core_doc.get("tree") != frozen["engine_tree"]
                        or core_doc.get("status") != "PASS"):
                    core_identity_errors.append(
                        f"core-{target}: expected Frontier {frozen['frontier']} commit "
                        f"{frozen['engine_commit']} tree {frozen['engine_tree']} PASS, "
                        f"got commit={core_doc.get('engine_commit')!r} tree={core_doc.get('tree')!r} "
                        f"status={core_doc.get('status')!r}"
                    )
            except Exception as exc:
                core_identity_errors.append(f"core-{target}: unreadable qualification.json: {exc}")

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
        "qualification_status": (
            "ALL_STAGES_VALID"
            if all_gates_passed and all_stages_passed and not core_identity_errors
            else "INCOMPLETE_OR_INVALID"
        ),
        "study_identity": {
            "frontier": frozen["frontier"],
            "contract_id": frozen["contract_id"],
            "candidate_release_tag": frozen["release_tag"],
            "baseline_release_tag": frozen["baseline_release_tag"],
            "engine_commit": frozen["engine_commit"],
            "engine_tree": frozen["engine_tree"],
            "primary_identities": frozen["primary_identities"],
            "diagnostic_identities": frozen["diagnostic_identities"],
        },
        "core_identity_errors": core_identity_errors,
        "gates": gates,
        "stages": stages,
        "write_errors": write_errors,
    }
    try:
        _write_json(terminal / "qualification-status.json", overall)
        text_lines = [
            f"qualification_status={overall['qualification_status']}",
            f"study_frontier={frozen['frontier']}",
            f"candidate_release_tag={frozen['release_tag']}",
            f"engine_commit={frozen['engine_commit']}",
            f"engine_tree={frozen['engine_tree']}",
        ]
        for name, status in gates.items():
            text_lines.append(f"gate_{name}={status}")
        for name, row in stages.items():
            text_lines.extend((f"stage_{name}={row['status']}",
                               f"stage_{name}_planned_trials={row['planned_trials']}",
                               f"stage_{name}_attempted_trials={row['attempted_trials']}",
                               f"stage_{name}_unattempted_trials={row['unattempted_trials']}"))
        for err in core_identity_errors:
            text_lines.append(f"core_identity_error={err}")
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
    fetch.add_argument("--role", choices=("candidate", "baseline"), default="candidate")
    fetch.add_argument("--output", type=pathlib.Path, required=True)
    download = commands.add_parser("download-asset")
    download.add_argument("--role", choices=("candidate", "baseline"), default="candidate")
    download.add_argument("--metadata", type=pathlib.Path, required=True)
    download.add_argument("--sha256", required=True)
    download.add_argument("--size", type=int, required=True)
    download.add_argument("--output", type=pathlib.Path, required=True)
    extract = commands.add_parser("extract-qualification-archive")
    extract.add_argument("--archive", type=pathlib.Path, required=True)
    extract.add_argument("--sha256", required=True)
    extract.add_argument("--target", choices=("gnu", "musl"), required=True)
    extract.add_argument("--destination", type=pathlib.Path, required=True)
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
            fetch_release_metadata(args.output, role=args.role)
            print(f"release_metadata=VERIFIED role={args.role} path={args.output}")
            return 0
        if args.command == "download-asset":
            download_asset_by_sha(args.metadata, args.sha256, args.size, args.output, role=args.role)
            print(f"asset=VERIFIED role={args.role} path={args.output} sha256={args.sha256} size={args.size}")
            return 0
        if args.command == "extract-qualification-archive":
            result = extract_qualification_archive(args.archive, args.sha256, args.target, args.destination)
            print(json.dumps(result, indent=2, sort_keys=True))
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
