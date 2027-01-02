#!/usr/bin/env python3
"""Single authoritative study identity contract for Frontier XIV.1 qualification.

All release allowlists, core qualification archive expectations, arm executable
identities, diagnostic provenance bindings, and validator expectations MUST be
derived from this module, which loads and verifies the frozen approved handoff
in ``frontier14_1/benchmark-integration-contract.json``.
"""
from __future__ import annotations

import copy
import json
import pathlib
from typing import Any

CONTRACT_PATH = pathlib.Path(__file__).resolve().parent / "benchmark-integration-contract.json"
REPOSITORY = "piperland/expensive-bench"
TAG_URL = f"https://github.com/{REPOSITORY}.git"

# Candidate prerelease (Frontier XIV.1 — exact 3 approved assets)
RELEASE_TAG = "qualification-xiv.1-42bbc398"
RELEASE_TARGET = "067da4e160d6285c3203dd0e7fb9acbfc2d47ba4"
RELEASE_API_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/tags/{RELEASE_TAG}"

# Historical XIII.1 prerelease (strictly scoped to Arm A baseline & diagnostic profiling baseline)
BASELINE_RELEASE_TAG = "qualification-xiii.1-dab86576"
BASELINE_RELEASE_TARGET = "f092d133a403de5e9db21d8d6b55717f916bcb09"
BASELINE_RELEASE_API_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/tags/{BASELINE_RELEASE_TAG}"

# Pinned asset sizes (bytes) verified from published GitHub prereleases
XIV1_CODING_AGENT_EVAL_SIZE = 1259232
XIV1_GNU_ARCHIVE_NAME = "expensive-frontier-xiv.1-kvm-qualification-x86_64-gnu-no-kernel.tar.gz"
XIV1_GNU_ARCHIVE_SHA256 = "3122a884bbde04dbfb400f8edaf592b5671220119d6c1f956c7cd6e34d500154"
XIV1_GNU_ARCHIVE_SIZE = 2941513
XIV1_MUSL_ARCHIVE_NAME = "expensive-frontier-xiv.1-kvm-qualification-x86_64-musl-no-kernel.tar.gz"
XIV1_MUSL_ARCHIVE_SHA256 = "5d82b104b17e3151226b704be2ee852d3987c87b3f346e084c47e4fb90c2d254"
XIV1_MUSL_ARCHIVE_SIZE = 3208230

XIII1_BASELINE_ASSET_NAME = "coding_agent_eval-optimized"
XIII1_BASELINE_ASSET_SIZE = 1260648
DIAGNOSTIC_BASELINE_ASSET_NAME = "coding_agent_eval-profiling-only"
DIAGNOSTIC_BASELINE_ASSET_SHA256 = "72e29711df9d0f22d5e4fd170fd50f493b6848814bb52357ae9f22546d730ebd"
DIAGNOSTIC_BASELINE_ASSET_SIZE = 1003960
DIAGNOSTIC_BASELINE_SOURCE_COMMIT = "3e2f8fffaf44b5a39fa568976ed3d0f8f4c0b43f"

FIRECRACKER_ARCHIVE_SHA256 = "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd"
FIRECRACKER_BINARY_SHA256 = "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba"

# Known stale historical hashes explicitly tracked for audit/negative verification
HISTORICAL_XII1_CODING_AGENT_EVAL_SHA256 = "39acf0b8c7126d07647d0880619d85fd1524f633fdb004e694ca7338f9a9fa17"
HISTORICAL_XII1_SOURCE_COMMIT = "1d9a990e6290f3fa3bf346d078b80a054acdb540"
HISTORICAL_XIII1_GNU_ARCHIVE_SHA256 = "94b1134640a209143d0dd16b402128a6e8c3e800772042304853b3e578102a7c"
HISTORICAL_XIII1_GNU_ARCHIVE_SIZE = 2937805
HISTORICAL_XIII1_MUSL_ARCHIVE_SHA256 = "5fe0757b0f79f4fe34fcd8d9b7206d21e8b44ff26a46d2ab07a3c58fdc748092"
HISTORICAL_XIII1_MUSL_ARCHIVE_SIZE = 3205268


def load_frozen_handoff(path: pathlib.Path = CONTRACT_PATH) -> dict[str, Any]:
    """Load and validate the frozen Frontier XIV.1 benchmark integration contract from disk."""
    raw = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("frozen handoff contract must be a JSON object")
    if raw.get("contract_id") != "expensive-frontier-xiv.1-executable-qualification-contract":
        raise ValueError(f"unexpected frozen handoff contract_id: {raw.get('contract_id')!r}")
    if raw.get("frontier") != "XIV.1":
        raise ValueError(f"unexpected frozen handoff frontier: {raw.get('frontier')!r}")
    return raw


def build_study_identity_from_handoff(handoff: dict[str, Any]) -> dict[str, Any]:
    """Derive the complete authoritative study identity contract from a frozen handoff dict."""
    preserved = handoff["preserved_identities"]
    candidate = handoff["candidate_identity"]
    core_suite = handoff["core_hardware_qualification_suite"]

    xiii1_commit = preserved["frontier_xiii_1_engine_commit"]
    xiii1_tree = preserved["frontier_xiii_1_engine_tree"]
    xiii1_sha = preserved["frontier_xiii_1_gnu_coding_agent_eval_sha256"]
    xiv_immutable_commit = preserved["frontier_xiv_immutable_checkpoint_commit"]
    fc_version = preserved["firecracker_version"]
    kernel_sha = preserved["omitted_vmlinux_sha256"]
    fixture_sha = {
        "initramfs.cpio.gz": preserved["initramfs_sha256"],
        "disk.ext4": preserved["disk_ext4_sha256"],
    }

    xiv1_commit = candidate["commit"]
    xiv1_tree = candidate["tree"]
    xiv1_branch = candidate["branch"]
    xiv1_coding_agent_sha = candidate["gnu_binaries"]["coding_agent_eval"]
    gnu_binaries = {
        k: candidate["gnu_binaries"][k]
        for k in ("expensive", "kvm_integration", "adversarial", "vertical_slice")
    }
    musl_binaries = {
        k: candidate["musl_binaries"][k]
        for k in ("expensive", "kvm_integration", "adversarial", "vertical_slice")
    }

    primary_identities = {
        "expensive_original": {
            "binary_sha256": xiii1_sha,
            "source_commit": xiii1_commit,
            "tree": xiii1_tree,
            "release_tag": BASELINE_RELEASE_TAG,
            "release_asset": XIII1_BASELINE_ASSET_NAME,
        },
        "expensive_optimized": {
            "binary_sha256": xiv1_coding_agent_sha,
            "source_commit": xiv1_commit,
            "tree": xiv1_tree,
            "release_tag": RELEASE_TAG,
            "release_asset": "coding_agent_eval",
        },
        "firecracker": {
            "archive_sha256": FIRECRACKER_ARCHIVE_SHA256,
            "binary_sha256": FIRECRACKER_BINARY_SHA256,
            "version": fc_version,
        },
    }
    diagnostic_identities = {
        "profile_baseline": {
            "binary_sha256": DIAGNOSTIC_BASELINE_ASSET_SHA256,
            "source_instrumentation_commit": DIAGNOSTIC_BASELINE_SOURCE_COMMIT,
            "release_tag": BASELINE_RELEASE_TAG,
            "release_asset": DIAGNOSTIC_BASELINE_ASSET_NAME,
        },
        "optimized_physical_profiled": copy.deepcopy(primary_identities["expensive_optimized"]),
        "optimized_auto_profiled": copy.deepcopy(primary_identities["expensive_optimized"]),
    }

    expected_assets = {
        "coding_agent_eval": (xiv1_coding_agent_sha, XIV1_CODING_AGENT_EVAL_SIZE),
        XIV1_GNU_ARCHIVE_NAME: (XIV1_GNU_ARCHIVE_SHA256, XIV1_GNU_ARCHIVE_SIZE),
        XIV1_MUSL_ARCHIVE_NAME: (XIV1_MUSL_ARCHIVE_SHA256, XIV1_MUSL_ARCHIVE_SIZE),
    }
    baseline_expected_assets = {
        XIII1_BASELINE_ASSET_NAME: (xiii1_sha, XIII1_BASELINE_ASSET_SIZE),
        DIAGNOSTIC_BASELINE_ASSET_NAME: (DIAGNOSTIC_BASELINE_ASSET_SHA256, DIAGNOSTIC_BASELINE_ASSET_SIZE),
        "expensive-kvm-qualification-x86_64-no-kernel.tar.gz": (
            HISTORICAL_XIII1_GNU_ARCHIVE_SHA256, HISTORICAL_XIII1_GNU_ARCHIVE_SIZE
        ),
        "expensive-kvm-qualification-x86_64-musl-no-kernel.tar.gz": (
            HISTORICAL_XIII1_MUSL_ARCHIVE_SHA256, HISTORICAL_XIII1_MUSL_ARCHIVE_SIZE
        ),
    }
    baseline_allowed_downloads = {
        XIII1_BASELINE_ASSET_NAME: (xiii1_sha, XIII1_BASELINE_ASSET_SIZE),
        DIAGNOSTIC_BASELINE_ASSET_NAME: (DIAGNOSTIC_BASELINE_ASSET_SHA256, DIAGNOSTIC_BASELINE_ASSET_SIZE),
    }

    return {
        "contract_id": handoff["contract_id"],
        "frontier": handoff["frontier"],
        "schema_version": "frontierxiv1-three-arm-v1",
        "release_tag": RELEASE_TAG,
        "release_target": RELEASE_TARGET,
        "release_api_url": RELEASE_API_URL,
        "expected_assets": expected_assets,
        "baseline_release_tag": BASELINE_RELEASE_TAG,
        "baseline_release_target": BASELINE_RELEASE_TARGET,
        "baseline_release_api_url": BASELINE_RELEASE_API_URL,
        "baseline_expected_assets": baseline_expected_assets,
        "baseline_allowed_downloads": baseline_allowed_downloads,
        "engine_commit": xiv1_commit,
        "engine_tree": xiv1_tree,
        "engine_branch": xiv1_branch,
        "parent_frontier_xiii_1_commit": xiii1_commit,
        "parent_frontier_xiv_commit": xiv_immutable_commit,
        "qualification_kernel_sha256": kernel_sha,
        "fixture_sha256": fixture_sha,
        "archive_names": {
            "gnu": XIV1_GNU_ARCHIVE_NAME,
            "musl": XIV1_MUSL_ARCHIVE_NAME,
        },
        "archive_sha256": {
            "gnu": XIV1_GNU_ARCHIVE_SHA256,
            "musl": XIV1_MUSL_ARCHIVE_SHA256,
        },
        "target_binary_sha256": {
            "gnu": gnu_binaries,
            "musl": musl_binaries,
        },
        "core_suites": {
            "kvm_integration": core_suite["per_target_breakdown"]["kvm_integration"],
            "adversarial": core_suite["per_target_breakdown"]["adversarial_kvm"],
            "vertical_slice": core_suite["per_target_breakdown"]["vertical_slice"],
        },
        "kvm_hardware_tests_expected_per_target": core_suite["gnu_kvm_tests"],
        "primary_identities": primary_identities,
        "diagnostic_identities": diagnostic_identities,
        "arm_configs": {
            "expensive_original": {
                "config_id": "primary_xiii1_baseline_physical",
                "binary_identity": "expensive_original",
                "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": "physical", "EXPENSIVE_PROFILE_PHASE": None},
            },
            "expensive_optimized": {
                "config_id": "primary_xiv1_candidate_physical",
                "binary_identity": "expensive_optimized",
                "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": "physical", "EXPENSIVE_PROFILE_PHASE": None},
            },
            "firecracker": {
                "config_id": "firecracker_v1_18_0",
                "binary_identity": "firecracker",
                "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": None, "EXPENSIVE_PROFILE_PHASE": None},
            },
        },
        "diagnostic_configs": {
            "profile_baseline": {
                "config_id": "diagnostic_profile_baseline",
                "binary_identity": "profile_baseline",
                "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": None, "EXPENSIVE_PROFILE_PHASE": "1"},
            },
            "optimized_physical_profiled": {
                "config_id": "diagnostic_xiv1_physical_profiled",
                "binary_identity": "optimized_physical_profiled",
                "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": "physical", "EXPENSIVE_PROFILE_PHASE": "1"},
            },
            "optimized_auto_profiled": {
                "config_id": "diagnostic_xiv1_auto_profiled",
                "binary_identity": "optimized_auto_profiled",
                "environment": {"EXPENSIVE_WORK_DISK_COPY_MODE": "auto", "EXPENSIVE_PROFILE_PHASE": "1"},
            },
        },
    }


def load_authoritative_study_identity(path: pathlib.Path = CONTRACT_PATH) -> dict[str, Any]:
    """Re-read the frozen handoff contract from disk and build the authoritative identity contract."""
    return build_study_identity_from_handoff(load_frozen_handoff(path))


_IDENTITY = load_authoritative_study_identity()

STUDY_CONTRACT_ID: str = _IDENTITY["contract_id"]
STUDY_FRONTIER: str = _IDENTITY["frontier"]
SCHEMA_VERSION: str = _IDENTITY["schema_version"]
EXPECTED_ASSETS: dict[str, tuple[str, int]] = _IDENTITY["expected_assets"]
BASELINE_EXPECTED_ASSETS: dict[str, tuple[str, int]] = _IDENTITY["baseline_expected_assets"]
BASELINE_ALLOWED_DOWNLOADS: dict[str, tuple[str, int]] = _IDENTITY["baseline_allowed_downloads"]
ENGINE_COMMIT: str = _IDENTITY["engine_commit"]
ENGINE_TREE: str = _IDENTITY["engine_tree"]
ENGINE_BRANCH: str = _IDENTITY["engine_branch"]
PARENT_FRONTIER_XIII_1_COMMIT: str = _IDENTITY["parent_frontier_xiii_1_commit"]
PARENT_FRONTIER_XIV_COMMIT: str = _IDENTITY["parent_frontier_xiv_commit"]
QUALIFICATION_KERNEL_SHA256: str = _IDENTITY["qualification_kernel_sha256"]
FIXTURE_SHA256: dict[str, str] = _IDENTITY["fixture_sha256"]
ARCHIVE_NAMES: dict[str, str] = _IDENTITY["archive_names"]
ARCHIVE_SHA256: dict[str, str] = _IDENTITY["archive_sha256"]
TARGET_BINARY_SHA256: dict[str, dict[str, str]] = _IDENTITY["target_binary_sha256"]
CORE_SUITES: dict[str, int] = _IDENTITY["core_suites"]
KVM_HARDWARE_TESTS_EXPECTED_PER_TARGET: int = _IDENTITY["kvm_hardware_tests_expected_per_target"]
PRIMARY_IDENTITIES: dict[str, dict[str, Any]] = _IDENTITY["primary_identities"]
DIAGNOSTIC_IDENTITIES: dict[str, dict[str, Any]] = _IDENTITY["diagnostic_identities"]
ARM_CONFIGS: dict[str, dict[str, Any]] = _IDENTITY["arm_configs"]
DIAGNOSTIC_CONFIGS: dict[str, dict[str, Any]] = _IDENTITY["diagnostic_configs"]

QUALIFICATION_MANIFEST_REQUIRED_FIELDS = frozenset({
    "schema_version",
    "archive",
    "kind",
    "frontier",
    "branch",
    "commit",
    "tree",
    "target",
    "files",
    "omitted_vmlinux_sha256",
    "kvm_hardware_tests_expected",
    "parent_frontier_xiii_1_commit",
    "parent_frontier_xiv_commit",
})


def verify_validator_expectations_against_frozen_handoff(
    primary_identities: dict[str, dict[str, Any]],
    diagnostic_identities: dict[str, dict[str, Any]],
    contract_path: pathlib.Path = CONTRACT_PATH,
) -> list[str]:
    """Ensure active validator expectations match the frozen handoff contract on disk.

    Prevents producer and validator from sharing a stale or mutated historical
    expectation in memory.
    """
    frozen = load_authoritative_study_identity(contract_path)
    errors: list[str] = []
    if primary_identities != frozen["primary_identities"]:
        errors.append("active primary_identities diverge from frozen Frontier XIV.1 handoff contract")
    if diagnostic_identities != frozen["diagnostic_identities"]:
        errors.append("active diagnostic_identities diverge from frozen Frontier XIV.1 handoff contract")
    return errors
