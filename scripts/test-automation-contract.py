#!/usr/bin/env python3
"""Deterministic caller regressions; --native requires a verified Renovate cache."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import tomllib
import unittest
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

from boxferry_ci import cargo_tools, devcontainer_validation
from boxferry_ci import release as shared_release
from boxferry_ci.contracts import ContractError
from boxferry_ci.eligibility import expected_ci_upgrade
from boxferry_ci.fresh_binding import BASE_OUTPUT, MODE_INPUT, caller_shape
from boxferry_ci.gate import verify_devcontainer_gate, verify_gate
from boxferry_ci.planner import Comparison, make_plan, path_profiles
from boxferry_ci.policy import Policy, load_policy
from boxferry_ci.recovery import reader_shape

ROOT = Path(__file__).resolve().parent.parent
POLICY = load_policy(ROOT / "scripts/validation-policy.json")


def shared_archive_fixture(
    metadata_path: str | None = ".devcontainer/Dockerfile", metadata_kind: bytes = tarfile.REGTYPE
) -> bytes:
    """Author the interface-1 closure without repository Git objects or network."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:") as archive:
        for path, data in (
            ("automation/pyproject.toml", b"[project]\nname = 'fixture'\n"),
            ("automation/uv.lock", b"version = 1\n"),
            ("renovate-presets/common.json", b"{}\n"),
        ):
            entry = tarfile.TarInfo(path)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        if metadata_path is not None:
            directory = tarfile.TarInfo(".devcontainer/")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            entry = tarfile.TarInfo(metadata_path)
            entry.type = metadata_kind
            entry.mode = 0o755
            data = b"ARG CARGO_DENY_VERSION=9.8.7\nRUN false\n"
            if entry.isfile():
                entry.size = len(data)
            if entry.issym():
                entry.linkname = "../automation/pyproject.toml"
            archive.addfile(entry, io.BytesIO(data) if entry.isfile() else None)
    return output.getvalue()


def hosted_gate_case(
    policy: Policy, event: str, profile: str
) -> tuple[dict[str, object], dict[str, dict[str, object]], Comparison]:
    """Author a caller plan with a separate exact tested merge candidate."""
    tested = "c" * 40
    pull = event in {"pull_request", "merge_group"}
    comparison = Comparison(
        event, "a" * 40 if pull else tested, "b" * 40 if pull else tested, tested
    )
    selected = policy.selected_jobs((profile,))
    plan: dict[str, object] = {
        "schema": 3,
        "repository": policy.repository,
        "event": event,
        "base_sha": comparison.base_sha,
        "head_sha": comparison.head_sha,
        "tested_sha": tested,
        "profile": profile,
        "profiles": [profile],
        "jobs": {job: job in selected for job in policy.jobs},
        "reasons": ["independent caller expectation"],
        "local_fingerprint": None,
    }
    needs: dict[str, dict[str, object]] = {
        job: {"result": "success" if job in selected else "skipped"} for job in policy.jobs
    }
    needs["validation-plan"] = {"result": "success"}
    if "devcontainer-validation" in selected:
        needs["devcontainer-validation"]["outputs"] = {"candidate_sha": tested}
    return plan, needs, comparison


def workflow_job(workflow: str, name: str) -> str:
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n.*?(?=^  [\w-]+:\n|\Z)", workflow)
    if match is None:
        raise ValueError(f"missing workflow job {name}")
    return match[0]


def require_strict_shared_rust_tasks(workflow: str) -> None:
    """All three Rust callers require explicit trusted policy tasks before setup."""
    for job, task in (("rust", "rust-quality"), ("coverage", "coverage"), ("msrv", "msrv")):
        block = workflow_job(workflow, job)
        if not re.search(
            r"(?m)^    uses: Strukturpiloten/boxferry/\.github/workflows/shared-rust-ci\.yml@[a-f0-9]{40} ",
            block,
        ) or re.findall(r"(?m)^      task: ([^\n]+)$", block) != [task]:
            raise ValueError("shared Rust caller must retain its task and immutable workflow")
        if re.findall(r"(?m)^      require_configured_task: ([^\n]+)$", block) != ["true"]:
            raise ValueError("shared Rust caller must require an explicit configured task")


def require_release_ci_permission_ceiling(release: str, ci: str) -> None:
    """A reusable workflow cannot elevate any explicitly declared callee job scope."""
    caller = workflow_job(release, "deterministic")
    declared = re.search(r"(?m)^    permissions:\n((?:      [^\n]+\n)+)", caller)
    if declared is None:
        raise ValueError("release caller must declare the reusable CI token ceiling")
    granted = dict(re.findall(r"^      ([a-z-]+): (read|write|none)$", declared[1], re.M))
    levels = {"none": 0, "read": 1, "write": 2}
    for name in re.findall(r"^  ([a-z][a-z-]*):$", ci, re.M):
        job = workflow_job(ci, name)
        requested = re.search(r"(?m)^    permissions:\n((?:      [^\n]+\n)+)", job)
        if requested is None:
            continue
        scopes = re.findall(r"^      ([a-z-]+): (read|write|none)$", requested[1], re.M)
        for scope, permission in scopes:
            if levels[permission] > levels[granted.get(scope, "none")]:
                raise ValueError(f"CI job {name} exceeds release caller permission for {scope}")


def require_eligibility_service_permissions(workflow: str) -> None:
    """The trusted service job grants exactly the immutable callee's required scopes."""
    if re.findall(r"(?m)^permissions:[^\n]*$", workflow) != ["permissions: {}"]:
        raise ValueError("eligibility workflow must grant no default token scopes")
    job = workflow_job(workflow, "eligibility")
    declared = re.search(r"(?ms)^    permissions:\n(.*?)(?=^    [a-z][a-z-]*:|\Z)", job)
    if declared is None or job.count("    permissions:\n") != 1:
        raise ValueError("eligibility service must declare its job-level token grant")
    rows = [
        line
        for line in declared[1].splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    scopes = re.findall(r"^      ([a-z-]+): (read|write|none)$", "\n".join(rows), re.M)
    required = {
        "actions": "write",
        "checks": "read",
        "contents": "read",
        "pull-requests": "write",
        "statuses": "write",
    }
    if len(scopes) != len(rows) or len(scopes) != len(required) or dict(scopes) != required:
        raise ValueError("eligibility service job must retain exactly the callee's five scopes")


def require_feature_qualification_permissions(workflow: str) -> None:
    """Match the selected shared feature worker's three read-only token scopes."""
    if re.findall(r"(?m)^permissions:[^\n]*$", workflow) != ["permissions:"]:
        raise ValueError("feature qualification must declare its workflow token scopes")
    declared = re.search(r"(?ms)^permissions:\n(.*?)(?=^[a-z][a-z_-]*:|\Z)", workflow)
    if declared is None or re.search(r"(?m)^    permissions:", workflow):
        raise ValueError("feature qualification must inherit its workflow token scopes")
    rows = [
        line
        for line in declared[1].splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    scopes = re.findall(r"^  ([a-z-]+): (read|write|none)$", "\n".join(rows), re.M)
    required = {"contents": "read", "checks": "read", "statuses": "read"}
    if len(scopes) != len(rows) or len(scopes) != len(required) or dict(scopes) != required:
        raise ValueError("feature qualification must grant exactly contents/checks/statuses read")


def require_selected_shared_node_caller(workflow: str, automation_sha: str) -> dict[str, str]:
    """Validate caller source binding/order/cache without inventing a Node authority."""
    if re.fullmatch(r"[a-f0-9]{40}", automation_sha) is None:
        raise ValueError("shared Node caller requires the exact selected immutable source")
    job = workflow_job(workflow, "documentation")
    steps = re.split(r"(?m)(?=^      - )", job)[1:]

    def one(token: str) -> tuple[int, str]:
        matches = [(index, step) for index, step in enumerate(steps) if token in step]
        if len(matches) != 1:
            raise ValueError(f"shared Node flow needs exactly one {token}")
        return matches[0]

    checkout_index, checkout = one("repository: Strukturpiloten/boxferry")
    python_index, python_step = one("uses: ./_automation/.github/actions/shared-python")
    node_index, node_step = one("uses: ./_automation/.github/actions/shared-node")
    npm_index, _npm = one("python3 scripts/shared-ci.py node-tool")
    if not checkout_index < python_index < node_index < npm_index:
        raise ValueError("selected checkout and shared Python must precede shared Node and npm")
    if (
        f"          ref: {automation_sha}\n" not in checkout
        or "          path: _automation\n" not in checkout
    ):
        raise ValueError("shared Node must use the same immutable _automation checkout")
    field_rows = re.findall(r"(?m)^          ([a-z-]+): ([^\n]+)$", node_step)
    fields = dict(field_rows)
    if len(field_rows) != len(fields):
        raise ValueError("shared Node inputs must not repeat keys")
    expected = {
        "automation-sha": automation_sha,
        "cache": "npm",
        "cache-dependency-path": "_automation/package-lock.json",
    }
    if fields != expected:
        raise ValueError(
            "shared Node must preserve only selected source, npm cache and selected producer lock"
        )
    if re.search(r"(?m)^\s+node-version:", job) or "uses: actions/setup-node@" in job:
        raise ValueError("consumer must not retain an independent Node version or setup route")
    return {"checkout_step": checkout, "python_step": python_step, "node_step": node_step}


def verified_renovate_cache(shared: Path, provided: str | None) -> Path:
    """Verify an explicitly supplied cache with the selected canonical verifier only."""
    from boxferry_ci import renovate_runtime

    if not provided:
        raise ValueError(
            "--native requires BOXFERRY_RENOVATE_PACKAGE; no runtime is acquired implicitly"
        )
    destination = Path(provided)
    if destination.is_symlink() or not destination.is_dir():
        raise ValueError("BOXFERRY_RENOVATE_PACKAGE must be an existing verified cache directory")
    image, version = renovate_runtime._pin(shared / "renovate-runtime.json")
    marker = destination / "source-image.txt"
    if marker.is_symlink() or not marker.is_file():
        raise ValueError("native Renovate cache lacks its canonical immutable image identity")
    with marker.open("rb") as stream:
        identity = stream.read(4097)
    if len(identity) > 4096 or identity.decode("utf-8").strip() != image:
        raise ValueError("native Renovate cache differs from the selected immutable image")
    renovate_runtime._verify(destination, version, renovate_runtime.run_command)
    return destination.absolute()


def declared_devcontainer_images(source: str) -> list[tuple[str, str, str, str | None]]:
    """Validate retained image release annotations and immutable digest declarations."""
    blocks = re.findall(
        r"(?m)^# renovate: datasource=docker depName=(\S+)\n"
        r"# release: (\S+)\n(FROM [^\n]+)$",
        source,
    )
    if len(blocks) != len(re.findall(r"(?m)^FROM ", source)):
        raise ValueError("every image needs an annotated tagged declaration")
    images = []
    for name, tag, declaration in blocks:
        words = declaration.split()
        if len(words) not in {2, 4} or (len(words) == 4 and words[2] != "AS"):
            raise ValueError("invalid image stage declaration")
        prefix = f"{name}:{tag}@"
        if not words[1].startswith(prefix):
            raise ValueError("image tag must match its release annotation")
        digest = words[1][len(prefix) :]
        if re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None:
            raise ValueError("image digest must be exact")
        images.append((name, tag, digest, words[3] if len(words) == 4 else None))
    return images


def devcontainer_image_owners(configuration: dict, source: str) -> list[tuple[dict, re.Match[str]]]:
    """Require one regex owner per declared image and disable competing native ownership."""
    if configuration.get("dockerfile", {}).get("enabled") is not False:
        raise ValueError("native Dockerfile extraction would duplicate ownership")
    images = {
        name: (tag, digest) for name, tag, digest, _alias in declared_devcontainer_images(source)
    }
    owners = []
    for manager in configuration["customManagers"]:
        if manager["customType"] != "regex" or not any(
            re.search(pattern[1:-1], ".devcontainer/Dockerfile")
            for pattern in manager["managerFilePatterns"]
        ):
            continue
        for pattern in manager["matchStrings"]:
            translated = re.sub(r"\(\?<([A-Za-z][A-Za-z0-9_]*)>", r"(?P<\1>", pattern)
            for match in re.finditer(translated, source):
                if match.groupdict().get("datasource") != "docker":
                    continue
                if images.get(match["depName"]) != (match["currentValue"], match["currentDigest"]):
                    raise ValueError("extractor identity differs from literal image declaration")
                if manager.get("versioningTemplate") != "docker":
                    raise ValueError("image versions require Docker versioning")
                owners.append((manager, match))
    names = [match["depName"] for _manager, match in owners]
    if len(names) != len(images) or set(names) != set(images):
        raise ValueError("each image must have exactly one owner")
    return owners


class ConsumerContracts(unittest.TestCase):
    def static_renovate_examples(self, config: dict[str, Any]) -> dict[str, Any]:
        # The shared static examples do not implement matchCurrentValue. Check the
        # exact override here and exercise its matchers in the real Renovate check.
        override = {
            "description": ["Automerge same-tag Fedora 45 digest refreshes after protected CI"],
            "matchManagers": ["custom.regex"],
            "matchFileNames": ["scripts/native-runtime-pins.sh"],
            "matchDatasources": ["docker"],
            "matchPackageNames": ["registry.fedoraproject.org/fedora"],
            "matchCurrentValue": "/^45$/",
            "matchUpdateTypes": ["digest"],
            "minimumReleaseAge": "0 days",
            "automerge": True,
        }
        rules = config["packageRules"]
        self.assertEqual([rule for rule in rules if "matchCurrentValue" in rule], [override])
        return {**config, "packageRules": [rule for rule in rules if rule != override]}

    def test_native_configuration_admits_actual_config_and_rejects_extra_environment(self) -> None:
        config = devcontainer_validation.validate_configuration(ROOT, "podman-lens")
        self.assertEqual(config, json.loads((ROOT / ".devcontainer/devcontainer.json").read_text()))
        self.assertEqual(
            set(config["containerEnv"]), {"CARGO_HOME", "CARGO_TARGET_DIR", "GH_CONFIG_DIR"}
        )
        image = (ROOT / ".devcontainer/Dockerfile").read_text()
        self.assertIn("ENV PODMAN_LENS_NODE_TOOLS_ROOT=/opt/podman-lens-file-tools", image)
        for extra in (
            {"PATH": "/usr/local/bin:/usr/bin:/bin"},
            {"PODMAN_LENS_NODE_TOOLS_ROOT": "/opt/podman-lens-file-tools"},
            {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "PODMAN_LENS_NODE_TOOLS_ROOT": "/opt/podman-lens-file-tools",
            },
        ):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                shutil.copytree(ROOT / ".devcontainer", root / ".devcontainer")
                changed = copy.deepcopy(config)
                changed["containerEnv"].update(extra)
                (root / ".devcontainer/devcontainer.json").write_text(json.dumps(changed))
                with self.assertRaisesRegex(
                    devcontainer_validation.ValidationError, "finite reviewed contract"
                ):
                    devcontainer_validation.validate_configuration(root, "podman-lens")

    def test_image_formatters_survive_both_finite_runtime_paths(self) -> None:
        config = devcontainer_validation.validate_configuration(ROOT, "podman-lens")
        provider_environment = dict(
            value.split("=", 1)
            for value in devcontainer_validation._runtime_environment(config, {}, "podman-lens")
        )
        image = (ROOT / ".devcontainer/Dockerfile").read_text()
        links = re.findall(
            r"ln -s (/opt/podman-lens-file-tools/node_modules/\.bin/\S+) "
            r"(/usr/local/bin/[^;\s]+);",
            image,
        )
        self.assertEqual(
            links,
            [
                (f"/opt/podman-lens-file-tools/node_modules/.bin/{name}", f"/usr/local/bin/{name}")
                for name in ("markdownlint-cli2", "prettier")
            ],
        )
        for label, path in (
            # The developer inherits image PATH; exercise the conventional finite
            # system subset instead of adding a consumer containerEnv override.
            ("developer", "/usr/local/bin:/usr/bin:/bin"),
            ("provider", provider_environment["PATH"]),
        ):
            with self.subTest(runtime=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                # Relocate every finite PATH entry into a private image filesystem fixture.
                environment = {"PATH": ":".join(str(root / part[1:]) for part in path.split(":"))}
                for source, destination in links:
                    executable = root / source[1:]
                    executable.parent.mkdir(parents=True, exist_ok=True)
                    executable.write_text("#!/bin/bash\nprintf '%s\\n' selected-installation\n")
                    executable.chmod(0o755)
                    public = root / destination[1:]
                    public.parent.mkdir(parents=True, exist_ok=True)
                command = "command -v markdownlint-cli2 && command -v prettier"
                missing = subprocess.run(
                    ["/bin/bash", "-c", command], env=environment, capture_output=True, timeout=10
                )
                self.assertEqual(missing.returncode, 1)
                for source, destination in links:
                    (root / destination[1:]).symlink_to(root / source[1:])
                found = subprocess.run(
                    ["/bin/bash", "-c", command + "; markdownlint-cli2; prettier"],
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(found.returncode, 0, found.stderr)
                self.assertEqual(
                    found.stdout.splitlines(),
                    [str(root / destination[1:]) for _, destination in links]
                    + ["selected-installation"] * 2,
                )

    def test_release_ci_permission_ceiling_covers_all_explicit_callee_scopes(self) -> None:
        release = (ROOT / ".github/workflows/release.yml").read_text()
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        classifier = workflow_job(ci, "api-release-type")
        self.assertIn("      pull-requests: read\n", classifier)
        require_release_ci_permission_ceiling(release, ci)
        caller = workflow_job(release, "deterministic")
        for replacement in ("", "      pull-requests: none\n"):
            narrowed = release.replace(
                caller, caller.replace("      pull-requests: read\n", replacement, 1), 1
            )
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                require_release_ci_permission_ceiling(narrowed, ci)
        expanded_classifier = classifier.replace(
            "    permissions:\n", "    permissions:\n      issues: read\n", 1
        )
        with self.assertRaises(ValueError):
            require_release_ci_permission_ceiling(
                release, ci.replace(classifier, expanded_classifier, 1)
            )

    def test_release_gate_consumes_every_real_prerequisite_receipt(self) -> None:
        policy = shared_release.load_policy(
            ROOT / ".github/release-policy.json", "Strukturpiloten/podman-lens"
        )
        jobs = ["deterministic", "release-metadata", "native-conformance", "semver", "release-gate"]
        self.assertEqual(policy["required_jobs"], jobs)
        self.assertIs(policy["publication_enabled"], True)
        self.assertNotIn("bootstrap_version", policy)
        candidate = "a" * 40
        needs: dict[str, Any] = {
            job: {"result": "success", "outputs": {"candidate_sha": candidate}} for job in jobs
        }
        needs["deterministic"]["outputs"]["deterministic_published_api_candidate_sha"] = candidate
        needs["semver"]["outputs"]["published_api_candidate_sha"] = candidate
        self.assertEqual(shared_release.verify_gate(policy, needs, candidate), candidate)
        for job in jobs:
            broken = dict(needs)
            broken.pop(job)
            with (
                self.subTest(job=job, missing=True),
                self.assertRaises(shared_release.ReleaseError),
            ):
                shared_release.verify_gate(policy, broken, candidate)
            for result in ("failure", "cancelled", "skipped", "", None, "unknown"):
                broken = {**needs, job: {"result": result, "outputs": {"candidate_sha": candidate}}}
                with (
                    self.subTest(job=job, result=result),
                    self.assertRaises(shared_release.ReleaseError),
                ):
                    shared_release.verify_gate(policy, broken, candidate)
            for outputs in (
                None,
                {},
                {"candidate_sha": ""},
                {"candidate_sha": "b" * 40},
                {"candidate_sha": "main"},
                {"candidate_sha": "a" * 39},
                {"candidate_sha": "A" * 40},
                {"candidate_sha": None},
            ):
                broken = {**needs, job: {"result": "success", "outputs": outputs}}
                with (
                    self.subTest(job=job, outputs=outputs),
                    self.assertRaises(shared_release.ReleaseError),
                ):
                    shared_release.verify_gate(policy, broken, candidate)
        with self.assertRaises(shared_release.ReleaseError):
            shared_release.verify_gate(policy, {**needs, "unknown": needs[jobs[0]]}, candidate)

    def test_release_packaging_keeps_root_relative_asset_paths(self) -> None:
        release = (ROOT / ".github/workflows/release.yml").read_text()
        publisher = workflow_job(release, "publish")
        package = publisher.split("      - name: Build release package and checksum\n", 1)[1].split(
            "\n      - name: ", 1
        )[0]
        self.assertNotIn("working-directory:", publisher)
        self.assertIn("path: source", publisher)
        self.assertIn("CRATE: ${{ steps.metadata.outputs.crate }}", package)
        self.assertIn(
            'uv run --locked --project "${GITHUB_WORKSPACE}/_automation/automation"', package
        )
        self.assertIn('python -m boxferry_ci.package_crate "${CRATE}"', package)
        self.assertIn("subject-path: ${{ steps.metadata.outputs.crate }}", publisher)
        self.assertIn(
            'gh release upload "${TAG}" --clobber "${CRATE}" "${CRATE}.sha256"', publisher
        )

    def test_release_direct_gate_and_read_only_prepare_bind_the_actual_shared_output(self) -> None:
        release = (ROOT / ".github/workflows/release.yml").read_text()
        gate = workflow_job(release, "shared-release-gate")
        self.assertIn(
            "needs: [deterministic, release-metadata, native-conformance, semver, release-gate]",
            gate,
        )
        self.assertIn("if: always()", gate)
        self.assertIn("needs_json: ${{ toJSON(needs) }}", gate)
        self.assertIn("config_path: .github/release-policy.json", gate)
        evidence = workflow_job(release, "release-gate")
        self.assertIn("needs: [deterministic, native-conformance, semver]", evidence)
        self.assertIn("if: needs.native-conformance.result == 'success'", evidence)
        self.assertNotIn("Require every validation prerequisite", evidence)
        self.assertNotIn("DETERMINISTIC:", evidence)
        self.assertLess(
            evidence.index("scripts/validate-native-evidence.sh"), evidence.index("id: binding")
        )
        metadata = workflow_job(release, "release-metadata")
        self.assertIn("candidate_sha: ${{ steps.metadata.outputs.candidate_sha }}", metadata)
        self.assertLess(
            metadata.index("scripts/check-release-metadata.sh --release"),
            metadata.index("printf 'candidate_sha="),
        )
        self.assertLess(
            metadata.index("scripts/extract-release-notes.sh"),
            metadata.index("printf 'candidate_sha="),
        )
        preparation = workflow_job(release, "release-preparation")
        self.assertIn("needs: shared-release-gate", preparation)
        self.assertIn("permissions:\n      contents: read\n", preparation)
        self.assertNotIn("inputs.validation_only", preparation)
        for forbidden in (
            "id-token:",
            "secrets.",
            "bootstrap-token:",
            "CARGO_REGISTRY_TOKEN",
            "environment:",
            "runs-on:",
            "timeout-minutes:",
            "steps:",
        ):
            self.assertNotIn(forbidden, preparation)
        for required in (
            "github.repository == 'Strukturpiloten/podman-lens'",
            "github.event_name == 'workflow_dispatch'",
            "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
            "candidate_sha: ${{ github.sha }}",
            "policy_sha: ${{ github.sha }}",
            "config_path: .github/release-policy.json",
            "validation_sha: ${{ needs.shared-release-gate.outputs.candidate_sha }}",
            "validation_result: ${{ needs.shared-release-gate.result }}",
            "published_api_candidate_sha: ${{ needs.shared-release-gate.outputs.published_api_candidate_sha }}",
        ):
            self.assertIn(required, preparation)
        publish = workflow_job(release, "publish")
        self.assertIn("needs: [shared-release-gate, release-preparation]", publish)
        for required in (
            "github.event_name == 'workflow_dispatch'",
            "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
            "inputs.validation_only != true",
            "needs.release-preparation.result == 'success'",
            "environment: release",
            "id-token: write",
            "validation-only: ${{ inputs.validation_only }}",
        ):
            self.assertIn(required, publish)
        for job in (preparation, publish):
            for required in (
                "needs.shared-release-gate.result == 'success'",
                "needs.shared-release-gate.outputs.candidate_sha == github.sha",
            ):
                self.assertIn(required, job)
            self.assertNotIn("bootstrap-token:", job)
        for required in (
            "uses: ./_automation/.github/actions/shared-crate-publish",
            "validation-sha: ${{ needs.shared-release-gate.outputs.candidate_sha }}",
            "validation-result: ${{ needs.shared-release-gate.result }}",
        ):
            self.assertIn(required, publish)
        revision = json.loads((ROOT / ".github/automation.json").read_text())["revision"]
        self.assertIn(f"shared-release-validation.yml@{revision}", gate)
        self.assertIn(f"automation_sha: {revision}", gate)
        self.assertIn(f"shared-release-inventory.yml@{revision}", preparation)
        self.assertIn(f"automation_sha: {revision}", preparation)
        self.assertIn(f"automation-sha: {revision}", publish)

    def test_release_validation_only_inventory_never_contacts_registry_or_mutates(self) -> None:
        candidate = "a" * 40
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
        metadata = {
            "workspace_members": ["podman-lens"],
            "packages": [
                {
                    "id": "podman-lens",
                    "name": "podman-lens",
                    "version": manifest["workspace"]["package"]["version"],
                    "manifest_path": str(ROOT / "Cargo.toml"),
                    "publish": ["crates-io"],
                    "dependencies": [],
                }
            ],
        }
        args = [
            "prepare-inventory",
            "--repository-root",
            str(ROOT),
            "--config",
            str(ROOT / ".github/release-policy.json"),
            "--candidate-sha",
            candidate,
            "--automation-sha",
            "b" * 40,
            "--validation-sha",
            candidate,
            "--validation-result",
            "success",
        ]
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(
                os.environ, {"GITHUB_REPOSITORY": "Strukturpiloten/podman-lens"}, clear=True
            ),
            patch.object(shared_release, "verify_bindings"),
            patch.object(
                shared_release.subprocess, "check_output", return_value=json.dumps(metadata)
            ) as read_metadata,
            patch.object(shared_release, "registry_status") as registry,
            patch.object(shared_release, "publish_crate") as publish,
            patch.object(shared_release.subprocess, "run") as mutate,
            patch("sys.stderr", new_callable=io.StringIO),
        ):
            output = Path(directory) / "output"
            os.environ["GITHUB_OUTPUT"] = str(output)
            published = ["--published-api-candidate-sha", candidate]
            self.assertEqual(shared_release.main([*args, *published]), 0)
            self.assertEqual(
                output.read_text(),
                f"candidate_sha={candidate}\npublished_api_candidate_sha={candidate}\n",
            )
            output.unlink()
            self.assertEqual(read_metadata.call_count, 1)
            self.assertEqual(
                read_metadata.call_args.args[0],
                ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
            )
            for extra in (
                ["--validation-sha", ""],
                ["--validation-sha", "main"],
                ["--validation-sha", "c" * 40],
                ["--validation-result", "failure"],
                ["--validation-result", "skipped"],
                ["--validation-result", "cancelled"],
                ["--published-api-candidate-sha", ""],
                ["--published-api-candidate-sha", "c" * 40],
                ["--validation-only", "false"],
                ["--bootstrap", "true"],
                ["--package", "podman-lens"],
            ):
                with self.subTest(extra=extra), self.assertRaises(SystemExit):
                    shared_release.main([*args, *published, *extra])
            with self.assertRaises(SystemExit):
                shared_release.main(args)
            self.assertEqual(read_metadata.call_count, 1)
            self.assertFalse(output.exists())
            with self.assertRaises(SystemExit):
                shared_release.main(
                    [
                        "publish-crate",
                        *args[1:],
                        "--package",
                        "podman-lens",
                        "--validation-only",
                        "true",
                    ]
                )
            registry.assert_not_called()
            publish.assert_not_called()
            mutate.assert_not_called()

    def test_native_reusable_receipt_follows_matrix_cleanup_and_exact_admission(self) -> None:
        native = (ROOT / ".github/workflows/native-podman-conformance.yml").read_text()
        self.assertIn("value: ${{ jobs.native-gate.outputs.candidate_sha }}", native)
        gate = workflow_job(native, "native-gate")
        self.assertIn("needs: [admit-candidate, native-api]", gate)
        self.assertIn("if: always()", gate)
        self.assertIn("    permissions:\n      contents: read\n", gate)
        self.assertIn("CANDIDATE_SHA: ${{ needs.admit-candidate.outputs.candidate_sha }}", gate)
        admission_step = workflow_job(native, "admit-candidate")
        self.assertIn(
            "github.event_name == 'workflow_dispatch' && inputs.release_validation != true && github.token",
            admission_step,
        )
        self.assertIn("persist-credentials: false", gate)
        steps = (
            'test "${NATIVE_RESULT}" = success',
            "Download current-run CI native evidence",
            "bash scripts/validate-native-evidence.sh",
            "id: binding",
        )
        positions = [gate.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))
        ci_event = "if: github.event_name == 'pull_request' || github.event_name == 'merge_group'"
        self.assertEqual(gate.count(ci_event), 3)
        release = workflow_job((ROOT / ".github/workflows/release.yml").read_text(), "release-gate")
        for pattern in (
            r"uses: actions/download-artifact@[^\n]+",
            r"pattern: podman-lens-native-api-[^\n]+",
        ):
            self.assertEqual(re.findall(pattern, gate), re.findall(pattern, release))
        matrix = workflow_job(native, "native-api")
        self.assertIn(
            "if: always()", matrix[matrix.index("- name: Remove disposable native service") :]
        )
        self.assertIn('bash scripts/cleanup-native-runtime.sh "${state_key}"', matrix)
        script = ApiPurposeContract.step_script(
            gate, "Require admitted candidate and every native cell successful"
        )
        candidate = "a" * 40
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for admission, outcome, receipt, succeeds in (
                ("success", "success", candidate, True),
                ("failure", "success", candidate, False),
                ("success", "failure", candidate, False),
                ("success", "cancelled", candidate, False),
                ("success", "skipped", candidate, False),
                ("success", "", candidate, False),
                ("success", "success", "", False),
                ("success", "success", "b" * 40, False),
                ("success", "success", "main", False),
            ):
                output.write_text("")
                result = subprocess.run(
                    ["bash", "-c", script],
                    capture_output=True,
                    text=True,
                    env={
                        **os.environ,
                        "ADMISSION_RESULT": admission,
                        "NATIVE_RESULT": outcome,
                        "CANDIDATE_SHA": receipt,
                        "GITHUB_SHA": candidate,
                        "GITHUB_OUTPUT": str(output),
                    },
                )
                with self.subTest(admission=admission, outcome=outcome, receipt=receipt):
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                    self.assertEqual(output.read_text(), "")

    def test_prose_examples_native_and_unknown_paths(self) -> None:
        for path, content, expected in (
            ("docs/public/acquisition/index.md", b"Plain prose.\n", {"executable-docs"}),
            (
                "docs/public/acquisition/index.md",
                b"```rust\nfn main() {}\n```",
                {"executable-docs"},
            ),
            ("docs/public/acquisition/index.md", b"Call `acquire_inventory`.", {"executable-docs"}),
            ("fixtures/native-regressions/capture.json", b"{}", {"full"}),
            ("scripts/native-runtime-pins.sh", b"changed", {"full"}),
            ("src/inventory.rs", b"changed", {"full"}),
            ("tests/native_release_contract.rs", b"changed", {"full"}),
            ("scripts/validation-policy.json", b"changed", {"full"}),
            (".devcontainer/Dockerfile", b"COPY unknown /new", {"full"}),
            (".devcontainer/devcontainer.json", b"{}", {"full"}),
            (".devcontainer/devcontainer-lock.json", b"{}", {"full"}),
            (".dockerignore", b"changed", {"full"}),
            (".github/automation.json", b"{}", {"full"}),
            ("scripts/install-file-tools.sh", b"changed", {"full"}),
            ("package-lock.json", b"{}", {"full"}),
            ("rust-toolchain.toml", b"changed", {"full"}),
            ("docs/internal/unknown.md", b"prose", {"full"}),
        ):
            with self.subTest(path=path, expected=expected):
                self.assertEqual(path_profiles(path, (content,), POLICY, set()), expected)
        self.assertEqual(POLICY.selected_jobs(("full",)), set(POLICY.jobs))
        self.assertEqual(
            POLICY.selected_jobs(("prose",)), {"documentation", "lockfile-release-age"}
        )
        self.assertFalse(any("cargo" in call for call in POLICY.local_commands["prose"]))
        self.assertIn(
            ("cargo", "test", "--locked", "--test", "public_guides"),
            POLICY.local_commands["executable-docs"],
        )

    def test_public_guide_inventory_changes_keep_the_targeted_contract(self) -> None:
        self.assertEqual(POLICY.executable_documentation_roots, ("docs/public/",))
        for evidence in ((b"New plain guide.\n",), (b"Deleted plain guide.\n",), ()):
            with self.subTest(evidence=evidence):
                self.assertEqual(
                    path_profiles("docs/public/new-guide/index.md", evidence, POLICY, set()),
                    {"executable-docs"},
                )
        self.assertEqual(
            POLICY.selected_jobs(("executable-docs",)),
            {"documentation", "lockfile-release-age"},
        )
        self.assertIn(
            ("cargo", "test", "--locked", "--test", "public_guides"),
            POLICY.local_commands["executable-docs"],
        )
        for command in POLICY.local_commands["executable-docs"]:
            self.assertFalse(
                {"ci-test", "ci-clippy", "llvm-cov", "ci-generators", "devcontainer-local"}
                & set(command)
            )
        hosted = workflow_job((ROOT / ".github/workflows/ci.yml").read_text(), "documentation")
        self.assertIn(".profile == 'executable-docs'", hosted)
        self.assertIn("run: cargo test --locked --test public_guides", hosted)

    def test_image_qualification_preserves_original_jobs_and_local_tasks(self) -> None:
        old_jobs = (
            "rust",
            "coverage",
            "msrv",
            "dependencies",
            "api-release-type",
            "api",
            "documentation",
            "lockfile-release-age",
        )
        self.assertEqual(POLICY.jobs, (*old_jobs, "devcontainer-validation"))
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        gate = workflow_job(ci, "pr-gate")
        dependencies = re.search(r"    needs:\n((?:      - [^\n]+\n)+)", gate)
        assert dependencies is not None
        self.assertEqual(
            dependencies[1].splitlines(),
            [f"      - {job}" for job in ("validation-plan", *POLICY.jobs, "native-conformance")],
        )
        self.assertTrue(POLICY.podman_native_conformance)
        native = workflow_job(ci, "native-conformance")
        for required in (
            "needs: validation-plan",
            "if: needs.validation-plan.outputs.select_native_conformance == 'true'",
            "permissions:\n      contents: read\n",
            "uses: ./.github/workflows/native-podman-conformance.yml",
            "release_validation: false",
            "candidate_sha: ${{ fromJSON(needs.validation-plan.outputs.plan).tested_sha }}",
        ):
            self.assertIn(required, native)
        self.assertIn("    if: always()\n", gate)
        self.assertIn(
            '--plan-json "${PLAN_JSON}" --needs-json "${NEEDS_JSON}" --devcontainer-validation',
            gate,
        )
        self.assertNotIn("continue-on-error", gate)
        local = (ROOT / "scripts/check-all.sh").read_text()
        self.assertNotIn("devcontainer-local", local)
        self.assertNotIn("--devcontainer-validation", local)
        self.assertNotIn("--outer-mode", local)
        self.assertIn("readonly total_steps=24", local)
        self.assertNotIn("devcontainer-validation", POLICY.tasks)
        self.assertEqual(
            POLICY.local_commands["full"], (("bash", "scripts/check-all.sh", "--check"),)
        )
        for event in ("pull_request", "merge_group", "push", "workflow_dispatch", "workflow_call"):
            for profile in (
                ("full", "prose", "executable-docs")
                if event in {"pull_request", "merge_group"}
                else ("full",)
            ):
                plan, needs, comparison = hosted_gate_case(POLICY, event, profile)
                verify_devcontainer_gate(plan, needs, POLICY, comparison, expected_plan=plan)
                for job in ("validation-plan", *POLICY.jobs):
                    broken = copy.deepcopy(needs)
                    del broken[job]
                    with (
                        self.subTest(event=event, profile=profile, missing=job),
                        self.assertRaises(ContractError),
                    ):
                        verify_devcontainer_gate(
                            plan, broken, POLICY, comparison, expected_plan=plan
                        )
                if profile == "full":
                    for job in POLICY.jobs:
                        for outcome in ("failure", "cancelled", "skipped"):
                            broken = {**needs, job: {"result": outcome}}
                            with (
                                self.subTest(event=event, job=job, outcome=outcome),
                                self.assertRaises(ContractError),
                            ):
                                verify_devcontainer_gate(
                                    plan, broken, POLICY, comparison, expected_plan=plan
                                )
                with self.assertRaises(ContractError):
                    verify_devcontainer_gate(
                        plan,
                        {**needs, "unexpected-image-job": {"result": "success"}},
                        POLICY,
                        comparison,
                        expected_plan=plan,
                    )

    def test_actual_seed_and_adopted_image_receipts_keep_the_original_plan(self) -> None:
        import boxferry_ci

        fixture = (
            Path(boxferry_ci.__file__).resolve().parents[2]
            / "tests/fixtures/devcontainer_seed/post-adoption-20261107/podman-lens-policy.json.txt"
        )
        seed = load_policy(fixture)
        self.assertEqual(POLICY.jobs[:-1], seed.jobs)
        self.assertEqual(POLICY.profile_jobs, seed.profile_jobs)
        self.assertEqual(POLICY.tasks, seed.tasks)
        self.assertEqual(POLICY.local_commands, seed.local_commands)
        for event in ("pull_request", "merge_group"):
            for profile in ("full", "prose", "executable-docs"):
                plan, needs, comparison = hosted_gate_case(seed, event, profile)
                untouched = copy.deepcopy(plan)
                seed_jobs = plan["jobs"]
                assert isinstance(seed_jobs, dict)
                self.assertNotIn("devcontainer-validation", seed_jobs)
                needs["devcontainer-validation"] = {
                    "result": "success",
                    "outputs": {"candidate_sha": comparison.tested_sha},
                }
                verify_devcontainer_gate(plan, needs, seed, comparison, expected_plan=untouched)
                self.assertEqual(plan, untouched)
                for outcome in (None, "failure", "cancelled", "skipped"):
                    broken = copy.deepcopy(needs)
                    if outcome is None:
                        del broken["devcontainer-validation"]
                    else:
                        broken["devcontainer-validation"] = {"result": outcome}
                    with (
                        self.subTest(event=event, profile=profile, outcome=outcome),
                        self.assertRaises(ContractError),
                    ):
                        verify_devcontainer_gate(
                            plan, broken, seed, comparison, expected_plan=untouched
                        )
                for receipt in (
                    {},
                    {"candidate_sha": comparison.base_sha},
                    {"candidate_sha": comparison.head_sha},
                    {"candidate_sha": "malformed"},
                ):
                    broken = copy.deepcopy(needs)
                    broken["devcontainer-validation"]["outputs"] = receipt
                    with self.subTest(receipt=receipt), self.assertRaises(ContractError):
                        verify_devcontainer_gate(
                            plan, broken, seed, comparison, expected_plan=untouched
                        )
        plan, needs, comparison = hosted_gate_case(POLICY, "pull_request", "prose")
        self.assertEqual(needs["devcontainer-validation"]["result"], "skipped")
        for receipt in ({}, {"candidate_sha": comparison.base_sha}):
            unexpected = {
                **needs,
                "devcontainer-validation": {"result": "success", "outputs": receipt},
            }
            with self.subTest(unexpected=receipt), self.assertRaises(ContractError):
                verify_devcontainer_gate(plan, unexpected, POLICY, comparison, expected_plan=plan)

    def test_manual_feature_caller_preserves_least_privilege_and_held_guards(self) -> None:
        workflow = (ROOT / ".github/workflows/devcontainer-feature-qualification.yml").read_text()
        require_feature_qualification_permissions(workflow)
        revision = json.loads((ROOT / ".github/automation.json").read_text())["revision"]
        self.assertIn("on:\n  workflow_dispatch:\npermissions:\n", workflow)
        job = workflow_job(workflow, "qualify")
        for required in (
            "github.repository == 'Strukturpiloten/podman-lens' &&",
            "github.ref == 'refs/heads/main' && github.event.repository.default_branch == 'main' &&",
            "github.event_name == 'workflow_dispatch'",
            f"shared-devcontainer-updates.yml@{revision}",
            f"      automation-sha: {revision}\n",
            "      app-private-key: ${{ secrets.RELEASE_PLZ_APP_PRIVATE_KEY }}\n",
        ):
            self.assertIn(required, job)
        self.assertNotIn("schedule:", workflow)
        for scope in ("contents", "checks", "statuses"):
            for replacement in ("", f"  {scope}: none\n", f"  {scope}: write\n"):
                changed = workflow.replace(f"  {scope}: read\n", replacement, 1)
                with (
                    self.subTest(scope=scope, replacement=replacement),
                    self.assertRaises(ValueError),
                ):
                    require_feature_qualification_permissions(changed)
        for before, after in (
            ("permissions:\n", "permissions: read-all\n"),
            ("permissions:\n", "permissions: write-all\n"),
            ("permissions:\n", "permissions: {}\n"),
            ("  checks: read\n", "  checks: read\n  checks: read\n"),
            ("  contents: read\n", "  contents: read\n  issues: read\n"),
            ("  contents: read\n", "  contents: read\n  pull-requests: write\n"),
            ("  qualify:\n", "  qualify:\n    permissions: {}\n"),
            ("  qualify:\n", "  qualify:\n    permissions:\n      checks: write\n"),
        ):
            changed = workflow.replace(before, after, 1)
            self.assertNotEqual(changed, workflow)
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                require_feature_qualification_permissions(changed)

    def test_image_caller_binds_seed_selector_and_every_recipe_input(self) -> None:
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        manifest = json.loads((ROOT / ".github/automation.json").read_text())
        image = workflow_job(ci, "devcontainer-validation")
        self.assertIn("needs: validation-plan", image)
        self.assertIn(
            "if: needs.validation-plan.outputs.select_devcontainer_validation != 'false'", image
        )
        self.assertIn("    permissions:\n      contents: read\n", image)
        self.assertIn("shared-devcontainer-validation.yml@" + manifest["revision"], image)
        inputs = dict(
            re.findall(r"^      ([a-z_]+): ([^\n]+)$", image.split("    with:\n", 1)[1], re.M)
        )
        self.assertEqual(
            inputs,
            {
                "candidate_sha": "${{ github.sha }}",
                "policy_sha": BASE_OUTPUT,
                "binding_mode": MODE_INPUT,
                "automation_sha": manifest["revision"],
                "config_path": "scripts/validation-policy.json",
            },
        )
        recipe = (ROOT / ".devcontainer/Dockerfile").read_text()
        copied = set()
        for line in recipe.splitlines():
            if line.startswith(("COPY ", "ADD ")) and "--from=" not in line:
                copied.update(line.split()[1:-1])
        self.assertEqual(
            copied,
            {
                "rust-toolchain.toml",
                "scripts/shared-ci.py",
                "scripts/install-host-tools.sh",
                ".github/automation.json",
                ".github/node-tools.json",
            },
        )
        for path in copied | {
            ".devcontainer/Dockerfile",
            ".devcontainer/verify-tools.sh",
            ".devcontainer/devcontainer.json",
            ".devcontainer/devcontainer-lock.json",
            "scripts/validation-policy.json",
            "Cargo.toml",
            "Cargo.lock",
        }:
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertEqual(
                path_profiles(path, (b"changed image input",), POLICY, set()), {"full"}, path
            )
        self.assertNotIn("install-file-tools.sh", recipe)
        self.assertNotIn("ACTIONLINT_VERSION", recipe)
        self.assertNotIn("LYCHEE_VERSION", recipe)
        self.assertIn("COPY scripts/shared-ci.py scripts/install-host-tools.sh", recipe)
        self.assertIn(
            "bash /opt/podman-lens-tooling/scripts/install-host-tools.sh /usr/local/bin", recipe
        )
        self.assertIn("--destination /usr/local/bin --python-tools", recipe)
        self.assertIn("chown -R vscode:vscode", recipe)
        self.assertIn("chmod -R a+rX /opt/podman-lens-tooling", recipe)
        configuration = json.loads((ROOT / ".devcontainer/devcontainer.json").read_text())
        lock = json.loads((ROOT / ".devcontainer/devcontainer-lock.json").read_text())
        self.assertLessEqual(set(configuration["features"]), set(lock["features"]))
        for entry in lock["features"].values():
            self.assertRegex(entry["integrity"], r"^sha256:[0-9a-f]{64}$")
            self.assertTrue(entry["resolved"].endswith("@" + entry["integrity"]))

    def test_direct_image_inputs_are_held_without_freezing_ordinary_dependencies(self) -> None:
        import boxferry_ci

        shared = Path(boxferry_ci.__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location(
            "held_image_presets", shared / "tests/test_presets.py"
        )
        assert spec is not None and spec.loader is not None
        presets = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(presets)
        config = self.static_renovate_examples(
            presets.consumer_config(ROOT / ".github/renovate.json")
        )
        source = (ROOT / ".devcontainer/Dockerfile").read_text()
        owners = devcontainer_image_owners(config, source)
        self.assertEqual(len(owners), 2)
        original_images = declared_devcontainer_images(source)
        for manager, match in owners:
            replacement = manager["autoReplaceStringTemplate"]
            for key, value in {
                "datasource": match["datasource"],
                "depName": match["depName"],
                "newValue": "99.0.0-reviewed",
                "newDigest": "sha256:" + "a" * 64,
            }.items():
                replacement = replacement.replace("{{{" + key + "}}}", value)
            updated = source[: match.start()] + replacement + source[match.end() :]
            projected = declared_devcontainer_images(updated)
            changed = next(image for image in projected if image[0] == match["depName"])
            self.assertEqual(changed[1:3], ("99.0.0-reviewed", "sha256:" + "a" * 64))
            self.assertEqual(
                [image[3] for image in projected], [image[3] for image in original_images]
            )
            self.assertEqual(len(devcontainer_image_owners(config, updated)), 2)
        mismatched = source.replace(
            "FROM docker.io/library/node:" + original_images[0][1] + "@",
            "FROM docker.io/library/node:99-mismatched@",
            1,
        )
        with self.assertRaisesRegex(ValueError, "tag must match"):
            declared_devcontainer_images(mismatched)
        duplicate = copy.deepcopy(config)
        duplicate["customManagers"].append(copy.deepcopy(owners[0][0]))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            devcontainer_image_owners(duplicate, source)
        for manager in config["customManagers"]:
            self.assertFalse(
                any(
                    re.search(pattern[1:-1], "scripts/install-file-tools.sh")
                    for pattern in manager["managerFilePatterns"]
                ),
                "the compatibility launcher must not retain a version-only owner",
            )
        installer = (ROOT / "scripts/install-file-tools.sh").read_text()
        self.assertNotIn("_version=", installer)
        self.assertNotIn("_checksum=", installer)
        held = [
            ("custom.regex", "docker", match["depName"], ".devcontainer/Dockerfile")
            for _manager, match in owners
        ] + [
            ("custom.regex", "crate", "cargo-deny", ".devcontainer/Dockerfile"),
            ("custom.regex", "crate", "cargo-semver-checks", ".devcontainer/Dockerfile"),
            ("custom.regex", "crate", "zizmor", ".devcontainer/Dockerfile"),
            (
                "devcontainer",
                "github-tags",
                "ghcr.io/devcontainers/features/github-cli",
                ".devcontainer/devcontainer.json",
            ),
            ("custom.regex", "github-releases", "cli/cli", ".devcontainer/devcontainer.json"),
        ]
        for manager, datasource, package, filename in held:
            effective = presets.effective(
                config,
                {
                    "manager": manager,
                    "datasource": datasource,
                    "packageName": package,
                    "fileName": filename,
                    "updateType": "major",
                },
            )
            with self.subTest(held=package, file=filename):
                self.assertFalse(effective["enabled"])
                self.assertFalse(effective.get("dependencyDashboardApproval", False))
        for manager, datasource, package, filename in (
            (
                "github-actions",
                "github-tags",
                "Strukturpiloten/boxferry",
                ".github/workflows/ci.yml",
            ),
            (
                "custom.regex",
                "github-digest",
                "Strukturpiloten/boxferry",
                ".github/automation.json",
            ),
            ("custom.regex", "github-tags", "rust-lang/rust", "rust-toolchain.toml"),
            ("cargo", "crate", "serde", "Cargo.toml"),
            ("custom.regex", "crate", "cargo-llvm-cov", ".devcontainer/Dockerfile"),
        ):
            effective = presets.effective(
                config,
                {
                    "manager": manager,
                    "datasource": datasource,
                    "packageName": package,
                    "fileName": filename,
                    "updateType": "major",
                },
            )
            with self.subTest(ordinary=package):
                self.assertNotEqual(effective.get("enabled"), False)
                self.assertTrue(effective["automerge"])
                self.assertFalse(effective["dependencyDashboardApproval"])
        coverage_owners = []
        for manager in config["customManagers"]:
            if not any(
                re.search(pattern[1:-1], ".devcontainer/Dockerfile")
                for pattern in manager["managerFilePatterns"]
            ):
                continue
            for expression in manager["matchStrings"]:
                translated = re.sub(r"\(\?<([A-Za-z][A-Za-z0-9_]*)>", r"(?P<\1>", expression)
                coverage_owners.extend(
                    match
                    for match in re.finditer(translated, source)
                    if match.groupdict().get("depName") == "cargo-llvm-cov"
                )
        self.assertEqual(len(coverage_owners), 1)
        self.assertEqual(coverage_owners[0]["datasource"], "crate")
        selected = cargo_tools.select(ROOT, "cargo-llvm-cov", require_candidate=True)
        self.assertEqual(coverage_owners[0]["currentValue"], selected.version)
        effective = presets.effective(
            config,
            {
                "manager": "custom.regex",
                "datasource": "crate",
                "packageName": "cargo-llvm-cov",
                "fileName": ".devcontainer/Dockerfile",
                "updateType": "major",
            },
        )
        self.assertEqual(effective["minimumReleaseAge"], "3 days")
        self.assertIsNone(effective.get("groupName"))
        self.assertNotIn("install-file-tools.sh", source)
        self.assertIn("COPY scripts/shared-ci.py", source)
        self.assertIn("UV_PYTHON_INSTALL_DIR", source)
        self.assertTrue((ROOT / ".devcontainer/devcontainer-lock.json").is_file())
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("scripts/install-host-tools.sh", ci)
        self.assertIn("run: actionlint", ci)
        self.assertLess(ci.index("scripts/install-host-tools.sh"), ci.index("run: actionlint"))
        for workflow in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotIn("scripts/install-file-tools.sh", workflow.read_text())

    def test_all_shared_rust_calls_require_explicit_tasks(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        require_strict_shared_rust_tasks(workflow)
        for task in ("rust-quality", "coverage", "msrv"):
            self.assertIn(task, POLICY.tasks)
            self.assertEqual(POLICY.tasks[task].timeout_seconds, 1800)
        self.assertEqual(
            POLICY.tasks["msrv"].commands, (("cargo", "ci-check"), ("cargo", "ci-policy"))
        )

    def test_strict_task_flags_reject_missing_false_and_quoted_values(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        flag = "      require_configured_task: true\n"
        for name in ("rust", "coverage", "msrv"):
            original = workflow_job(workflow, name)
            for replacement in (
                "",
                "      require_configured_task: false\n",
                '      require_configured_task: "true"\n',
            ):
                with self.subTest(job=name, replacement=replacement), self.assertRaises(ValueError):
                    require_strict_shared_rust_tasks(
                        workflow.replace(original, original.replace(flag, replacement, 1), 1)
                    )

    def test_selected_producer_strict_resolver_preserves_tasks_and_rejects_absence(self) -> None:
        import argparse
        import dataclasses

        from boxferry_ci.__main__ import _task

        for name in ("rust-quality", "coverage", "msrv"):
            for operation in ("check-task", "run"):
                arguments = argparse.Namespace(
                    command=operation, task=name, require_configured_task=True
                )
                with self.subTest(task=name, operation=operation):
                    self.assertEqual(_task(arguments, POLICY), POLICY.tasks[name])
                    missing = dataclasses.replace(
                        POLICY,
                        tasks={key: value for key, value in POLICY.tasks.items() if key != name},
                    )
                    with (
                        patch(
                            "boxferry_ci.__main__.git", side_effect=AssertionError("alias fallback")
                        ),
                        self.assertRaisesRegex(ContractError, "not explicitly configured"),
                    ):
                        _task(arguments, missing)

    def test_rust_coverage_and_complete_local_contract_are_preserved(self) -> None:
        calls = POLICY.task("rust-quality").commands
        for alias in (
            "ci-check",
            "ci-policy",
            "ci-clippy",
            "ci-test",
            "ci-doctest",
            "ci-doc",
            "ci-package",
        ):
            self.assertIn(("cargo", alias), calls)
        self.assertIn(("bash", "scripts/check-native-release-contract.sh"), calls)
        self.assertEqual(
            POLICY.task("coverage").commands,
            (
                ("cargo", "llvm-cov", "clean", "--locked"),
                (
                    "cargo",
                    "llvm-cov",
                    "--locked",
                    "--no-clean",
                    "--workspace",
                    "--all-features",
                    "--all-targets",
                    "--summary-only",
                ),
            ),
        )
        self.assertEqual(
            POLICY.local_commands["full"], (("bash", "scripts/check-all.sh", "--check"),)
        )
        coverage = workflow_job((ROOT / ".github/workflows/ci.yml").read_text(), "coverage")
        self.assertIn("task: coverage", coverage)
        self.assertNotIn("cargo install", coverage)

        local = (ROOT / "scripts/check-all.sh").read_text()
        self.assertIn("readonly total_steps=24", local)
        for token in (
            "CARGO_TARGET_DIR must be inside this worktree",
            "coverage_target_dir=",
            "--package cargo-llvm-cov --require-candidate",
            'RUSTUP_TOOLCHAIN="${coverage_rust_channel}" cargo llvm-cov clean --locked',
            'RUSTUP_TOOLCHAIN="${coverage_rust_channel}" cargo llvm-cov --locked --no-clean',
            "semver_target_dir=",
            "cargo ci-clippy",
            "cargo ci-test",
            "cargo package --locked --allow-dirty",
            "cargo deny --all-features check",
            "bash scripts/check-native-release-contract.sh",
            "scripts/shared-ci.py run --task python-quality",
        ):
            self.assertIn(token, local)

    def test_effective_renovate_policy_preserves_automatic_updates(self) -> None:
        import boxferry_ci

        shared = Path(boxferry_ci.__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location(
            "shared_presets", shared / "tests/test_presets.py"
        )
        assert spec is not None and spec.loader is not None
        presets = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(presets)
        config = self.static_renovate_examples(
            presets.consumer_config(ROOT / ".github/renovate.json")
        )
        presets.assert_automatic_policy(config)
        for dependency in (
            {
                "manager": "custom.regex",
                "datasource": "custom.fedora-podman",
                "packageName": "podman-fedora-45",
                "fileName": "scripts/native-runtime-pins.sh",
            },
            {
                "manager": "custom.regex",
                "datasource": "docker",
                "packageName": "registry.fedoraproject.org/fedora",
                "fileName": "scripts/native-runtime-pins.sh",
            },
            {
                "manager": "custom.regex",
                "datasource": "github-releases",
                "packageName": "astral-sh/uv",
                "fileName": "scripts/install-host-tools.sh",
            },
            {
                "manager": "devcontainer",
                "datasource": "github-tags",
                "packageName": "ghcr.io/devcontainers/features/github-cli",
                "depType": "feature",
                "fileName": ".devcontainer/devcontainer.json",
            },
        ):
            result = presets.effective(config, {**dependency, "updateType": "major"})
            if dependency.get("depType") == "feature":
                self.assertFalse(result["enabled"])
            elif dependency["fileName"] == "scripts/native-runtime-pins.sh":
                self.assertTrue(result.get("enabled", True))
                self.assertFalse(result["automerge"])
                self.assertTrue(
                    presets.effective(
                        config, {**dependency, "fileName": "scripts/unrelated-runtime.sh"}
                    )["automerge"]
                )
            else:
                self.assertTrue(result.get("enabled", True))
                self.assertTrue(result["automerge"])
            self.assertFalse(result["dependencyDashboardApproval"])
            self.assertEqual(result["minimumReleaseAge"], "3 days")

    def test_shared_node_caller_uses_same_selected_python_and_existing_cache(self) -> None:
        revision = json.loads((ROOT / ".github/automation.json").read_text())["revision"]
        flow = require_selected_shared_node_caller(
            (ROOT / ".github/workflows/ci.yml").read_text(), revision
        )
        self.assertIn("cache: npm", flow["node_step"])
        self.assertIn("cache-dependency-path: _automation/package-lock.json", flow["node_step"])
        self.assertFalse((ROOT / "package-lock.json").exists())
        self.assertFalse((ROOT / "package.json").exists())
        self.assertNotIn("node-version:", flow["node_step"])

    def test_shared_node_caller_rejects_source_order_version_and_cache_drift(self) -> None:
        revision = json.loads((ROOT / ".github/automation.json").read_text())["revision"]
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        flow = require_selected_shared_node_caller(workflow, revision)
        node_step = flow["node_step"]
        for changed in (
            node_step.replace(revision, "b" * 40),
            node_step.replace(f"          automation-sha: {revision}\n", ""),
            node_step.replace("        with:\n", "        with:\n          node-version: 99.0.0\n"),
            node_step.replace("cache: npm", 'cache: ""'),
            node_step.replace(
                "package-lock.json", "_automation/automation/devcontainer/package-lock.json"
            ),
            node_step + node_step,
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                require_selected_shared_node_caller(
                    workflow.replace(node_step, changed, 1), revision
                )
        adjacent = flow["python_step"] + node_step
        self.assertIn(adjacent, workflow)
        with self.assertRaises(ValueError):
            require_selected_shared_node_caller(
                workflow.replace(adjacent, node_step + flow["python_step"], 1), revision
            )
        job = workflow_job(workflow, "documentation")
        changed_job = job.replace(
            flow["checkout_step"], flow["checkout_step"].replace(revision, "b" * 40), 1
        )
        with self.assertRaises(ValueError):
            require_selected_shared_node_caller(workflow.replace(job, changed_job, 1), revision)

    def test_unique_native_and_local_python_pin_ownership(self) -> None:
        config = json.loads((ROOT / ".github/renovate.json").read_text())
        managers = config["customManagers"]
        for marker in ("PODMAN_NATIVE_RPM_BUILD", "PODMAN_NATIVE_BASE_IMAGE"):
            self.assertEqual(sum(marker in json.dumps(manager) for manager in managers), 1)
        installer = (ROOT / "scripts/install-host-tools.sh").read_text()
        self.assertNotIn("uv_version", installer)
        with (ROOT / "pyproject.toml").open("rb") as stream:
            tools = tomllib.load(stream)
        self.assertEqual(set(tools), {"tool"})
        self.assertEqual(set(tools["tool"]), {"ruff", "ty"})
        self.assertNotIn("mypy", (ROOT / "pyproject.toml").read_text())

    def test_native_input_fetch_rejects_missing_artifacts_and_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            bin_dir = work / "bin"
            bin_dir.mkdir()
            output = work / "output"
            output.mkdir()
            fetch = work / "fetch-native-runtime-inputs.sh"
            shutil.copyfile(ROOT / "scripts" / fetch.name, fetch)
            pins = (ROOT / "scripts/native-runtime-pins.sh").read_text()
            artifacts = {
                "repomd.xml": b"",
                "primary": b"pinned primary index",
                "binary": b"signed x86_64 RPM",
                "source": b"signed source RPM",
                "upstream": b"upstream source",
                "image": b'{"manifests":[{"platform":{"os":"linux","architecture":"amd64"}}]}',
            }

            def digest(name: str) -> str:
                return hashlib.sha256(artifacts[name]).hexdigest()

            artifacts["repomd.xml"] = (
                '<data type="primary">\n'
                f'<location href="repodata/{digest("primary")}-primary.xml.zst"/>\n'
                "</data>\n"
            ).encode()
            for name, key in {
                "REPOMD_SHA256": "repomd.xml",
                "PRIMARY_SHA256": "primary",
                "RPM_SHA256": "binary",
                "SOURCE_RPM_SHA256": "source",
                "SOURCE_ARCHIVE_SHA256": "upstream",
            }.items():
                pins = re.sub(
                    rf"(?m)^(readonly PODMAN_NATIVE_{name}=)[0-9a-f]{{64}}$",
                    lambda match, key=key: match[1] + digest(key),
                    pins,
                )
            pins = re.sub(r"@sha256:[0-9a-f]{64}", "@sha256:" + digest("image"), pins)
            (work / "native-runtime-pins.sh").write_text(pins)
            for name, content in artifacts.items():
                (work / name).write_bytes(content)
            curl = bin_dir / "curl"
            curl.write_text(
                textwrap.dedent("""\
                    #!/usr/bin/env bash
                    set -eu
                    while [[ "$1" != --output ]]; do shift; done
                    case "$3" in
                      *repomd.xml) artifact=repomd.xml ;;
                      *primary.xml.zst) artifact=primary ;;
                      *.x86_64.rpm) artifact=binary ;;
                      *.src.rpm)
                        [[ "$MODE" != missing ]] || exit 22
                        if [[ "$MODE" == drift ]]; then printf 'corrupt' > "$2"; exit 0; fi
                        [[ "$3" == */data/signed/* ]] || exit 22
                        artifact=source ;;
                      *codeload.github.com*) artifact=upstream ;;
                      */v2/fedora/manifests/*) artifact=image ;;
                      *) exit 1 ;;
                    esac
                    cp -- "$FIXTURES/$artifact" "$2"
                    """)
            )
            git = bin_dir / "git"
            git.write_text('#!/usr/bin/env bash\nprintf "%s\\t%s\\n" "$SOURCE_REVISION" "$3"\n')
            for executable in (curl, git):
                executable.chmod(0o700)
            revision = re.search(r"PODMAN_NATIVE_SOURCE_REVISION=([0-9a-f]{40})", pins)
            assert revision is not None
            for mode, expected in (
                ("success", ""),
                ("missing", "is unavailable from the reviewed Fedora providers"),
                ("drift", "SHA-256 mismatch"),
            ):
                with self.subTest(mode=mode):
                    result = subprocess.run(
                        ["bash", str(fetch), str(output)],
                        env={
                            **os.environ,
                            "PATH": f"{bin_dir}:{os.environ['PATH']}",
                            "FIXTURES": str(work),
                            "MODE": mode,
                            "SOURCE_REVISION": revision[1],
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, int(bool(expected)), result.stderr)
                    if expected:
                        self.assertIn(expected, result.stderr)
                    else:
                        self.assertEqual(
                            (output / "podman.src.rpm").read_bytes(), artifacts["source"]
                        )

    def check_shared_node_caller_has_no_independent_node_version_owner(self) -> None:
        """Explicit --native check; ordinary caller tests never acquire this runtime."""
        import boxferry_ci

        shared = Path(boxferry_ci.__file__).resolve().parents[2]
        runtime = verified_renovate_cache(shared, os.environ.get("BOXFERRY_RENOVATE_PACKAGE"))
        node = shutil.which("node")
        assert node is not None
        script = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
(async () => {
  const [runtime, root, shared] = process.argv.slice(1);
  const pin = JSON.parse(fs.readFileSync(path.join(shared, "automation/renovate-runtime.json")));
  const expected = pin.image.match(/^ghcr\.io\/renovatebot\/renovate:([0-9]+\.[0-9]+\.[0-9]+)@sha256:[a-f0-9]{64}$/);
  assert(expected);
  assert.equal(JSON.parse(fs.readFileSync(path.join(runtime, "package.json"))).version, expected[1]);
  const base = path.join(runtime, "dist");
  await require(path.join(base, "logger/index.js")).init();
  assert.equal(require(path.join(base, "util/regex.js")).regexEngineStatus.type, "available");
  require(path.join(base, "config/global.js")).GlobalConfig.set({ localDir: root });
  const memory = require(path.join(base, "util/cache/memory/index.js")); memory.init();
  const raw = JSON.parse(fs.readFileSync(path.join(root, ".github/renovate.json")));
  const revision = JSON.parse(fs.readFileSync(path.join(root, ".github/automation.json"))).revision;
  for (const reference of raw.extends) {
    const match = reference.match(/^github>Strukturpiloten\/boxferry\/\/renovate-presets\/(common|rust)#([a-f0-9]{40})$/);
    assert(match && match[2] === revision);
    memory.set("preset:" + reference, JSON.parse(fs.readFileSync(path.join(shared, "renovate-presets", match[1] + ".json"))));
  }
  const { validateConfig } = require(path.join(base, "config/validation.js"));
  const validation = await validateConfig("repository", raw);
  assert.deepEqual(validation.errors, []);
  assert.deepEqual(validation.warnings, []);
  const { config } = await require(path.join(base, "config/presets/index.js")).resolveConfigPresets(raw);
  const native = require(path.join(base, "modules/manager/github-actions/index.js"));
  const regex = require(path.join(base, "modules/manager/custom/regex/index.js"));
  const { matchRegexOrGlobList } = require(path.join(base, "util/string-match.js"));
  const { applyPackageRules } = require(path.join(base, "util/package-rules/index.js"));
  const file = ".github/workflows/ci.yml";
  const source = fs.readFileSync(path.join(root, file), "utf8");
  const isNode = (dep) => dep.depName === "node" || dep.packageName === "actions/node-versions";
  async function verify(content) {
    assert(content.includes("uses: ./_automation/.github/actions/shared-node"));
    assert(!/^\s+node-version:/m.test(content));
    const extracted = await native.extractPackageFile(content, file, config["github-actions"] ?? {});
    const nativeRows = (extracted?.deps ?? []).filter(isNode);
    const customRows = [];
    for (const manager of config.customManagers ?? []) {
      if (manager.customType !== "regex" || !matchRegexOrGlobList(file, manager.managerFilePatterns)) continue;
      for (const dep of regex.extractPackageFile(content, file, manager)?.deps ?? []) {
        if (!isNode(dep)) continue;
        const effective = await applyPackageRules({ ...config, ...manager, ...dep, manager: "custom.regex", packageFile: file, updateType: "patch" }, "consumer Node inactivity");
        customRows.push({ dependency: dep, enabled: effective.enabled !== false });
      }
    }
    assert.equal(nativeRows.length, 0, "local composite caller must have no independent native Node version row");
    assert.equal(customRows.length, 0, "local composite caller must have no independent custom Node version row");
    return { nativeRows, customRows };
  }
  const actual = await verify(source);
  const literal = source + "\n  forbidden-node-fixture:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/setup-node@" + "a".repeat(40) + "\n        with:\n          node-version: 99.0.0\n";
  await assert.rejects(verify(literal));
  const recipeFile = ".devcontainer/Dockerfile";
  const recipe = fs.readFileSync(path.join(root, recipeFile), "utf8");
  const coverageRows = [];
  for (const manager of config.customManagers ?? []) {
    if (!matchRegexOrGlobList(recipeFile, manager.managerFilePatterns ?? [])) continue;
    const extracted = regex.extractPackageFile(recipe, recipeFile, manager);
    for (const [depIndex, dep] of (extracted?.deps ?? []).entries()) {
      if (dep.depName === "cargo-llvm-cov") coverageRows.push({manager, dep, depIndex});
    }
  }
  assert.equal(coverageRows.length, 1, "coverage keeps its existing sole ARG extractor");
  const {manager: coverageManager, dep: coverageDep, depIndex} = coverageRows[0];
  assert.equal(coverageDep.datasource, "crate");
  const scratch = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "podman-coverage-replacement-"));
  let replacement;
  try {
    fs.mkdirSync(path.join(scratch, ".devcontainer"));
    fs.writeFileSync(path.join(scratch, recipeFile), recipe);
    require(path.join(base, "config/global.js")).GlobalConfig.set({localDir: scratch});
    replacement = await require(path.join(base, "workers/repository/update/branch/auto-replace.js")).doAutoReplace({
      ...coverageManager, ...coverageDep, manager: "regex", depIndex,
      packageFile: recipeFile, newValue: "99.7.3"
    }, recipe, false);
  } finally {
    require(path.join(base, "config/global.js")).GlobalConfig.set({localDir: root});
    fs.rmSync(scratch, {recursive: true, force: true});
  }
  assert.equal(fs.readFileSync(path.join(root, recipeFile), "utf8"), recipe);
  assert.equal(replacement, recipe.replace(
    "ARG CARGO_LLVM_COV_VERSION=" + coverageDep.currentValue,
    "ARG CARGO_LLVM_COV_VERSION=99.7.3"));
  const normalizationPath = path.join(base, "workers/repository/extract/manager-files.js");
  const normalizedCoverage = {...coverageDep};
  require(normalizationPath).normalizeDepNames(normalizedCoverage);
  const coveragePolicy = await applyPackageRules({
    ...config, ...normalizedCoverage, manager: "custom.regex",
    packageFile: recipeFile, updateType: "patch"
  }, "candidate coverage policy");
  const unnormalizedPolicy = await applyPackageRules({
    ...config, ...coverageDep, manager: "custom.regex",
    packageFile: recipeFile, updateType: "patch"
  }, "negative control without real manager normalization");
  assert.equal(unnormalizedPolicy.enabled, false);
  assert.equal(coveragePolicy.enabled, true);
  assert.equal(coveragePolicy.minimumReleaseAge, "3 days");
  assert.equal(coveragePolicy.automerge, true);
  assert.equal(coveragePolicy.dependencyDashboardApproval, false);
  assert.equal(coveragePolicy.groupName ?? null, null, "existing coverage grouping remains unchanged");
  for (const name of ["cargo-deny", "cargo-semver-checks", "zizmor"]) {
    const held = await applyPackageRules({
      ...config, manager: "custom.regex", datasource: "crate", packageName: name,
      packageFile: recipeFile, updateType: "patch"
    }, "other image tools retain hold");
    assert.equal(held.enabled, false, name);
  }
  const obsolete = "# renovate: datasource=crate depName=cargo-llvm-cov\n" +
    "          run: cargo install --locked --version 99.7.3 cargo-llvm-cov\n";
  for (const manager of config.customManagers ?? []) {
    if (!matchRegexOrGlobList(file, manager.managerFilePatterns ?? [])) continue;
    const rows = regex.extractPackageFile(obsolete, file, manager)?.deps ?? [];
    assert.equal(rows.filter((dep) => dep.depName === "cargo-llvm-cov").length, 0);
  }
  const pinsFile = "scripts/native-runtime-pins.sh";
  const pins = fs.readFileSync(path.join(root, pinsFile), "utf8");
  const pinRows = [];
  for (const manager of config.customManagers ?? []) {
    if (!matchRegexOrGlobList(pinsFile, manager.managerFilePatterns ?? [])) continue;
    for (const [depIndex, dep] of (regex.extractPackageFile(pins, pinsFile, manager)?.deps ?? []).entries()) {
      require(normalizationPath).normalizeDepNames(dep);
      const policy = await applyPackageRules({
        ...config, ...manager, ...dep, manager: "custom.regex", packageFile: pinsFile,
        updatePinnedDependencies: true, rangeStrategy: "replace"
      }, "native runtime policy");
      assert.notEqual(policy.enabled, false);
      assert.equal(policy.automerge, false);
      assert.equal(policy.minimumReleaseAge, "3 days");
      pinRows.push({manager, dep, depIndex, policy});
    }
  }
  assert.deepEqual(pinRows.map(row => row.dep.datasource).sort(), ["custom.fedora-podman", "docker"]);
  const build = pinRows.find(row => row.dep.datasource === "custom.fedora-podman");
  const baseImage = pinRows.find(row => row.dep.datasource === "docker");
  assert.equal(baseImage.dep.currentValue, "45");
  assert.match(baseImage.dep.currentDigest, /^sha256:[a-f0-9]{64}$/);
  const { resolveUpdateTypeConfig } = require(
    path.join(base, "workers/repository/process/lookup/filter-checks.js")
  );
  const refresh = await resolveUpdateTypeConfig(baseImage.policy, "digest");
  assert.equal(refresh.automerge, true);
  assert.equal(refresh.minimumReleaseAge, "0 days");
  assert.equal(refresh.automergeType, "pr");
  assert.equal(refresh.platformAutomerge, false);
  assert.equal(refresh.allowedVersions, "/^45$/");
  for (const [policy, updateType] of [
    [baseImage.policy, "pinDigest"],
    [baseImage.policy, "major"],
    [{...baseImage.policy, currentValue: "46"}, "digest"],
    [build.policy, "patch"],
  ]) {
    const manual = await resolveUpdateTypeConfig(policy, updateType);
    assert.equal(manual.automerge, false);
    assert.equal(manual.minimumReleaseAge, "3 days");
  }
  for (const change of [
    {packageFile: "scripts/unrelated-runtime.sh"},
    {manager: "dockerfile"},
    {datasource: "github-tags"},
    {packageName: "registry.fedoraproject.org/other"},
  ]) {
    const other = await resolveUpdateTypeConfig({...baseImage.policy, ...change}, "digest");
    assert.equal(other.minimumReleaseAge, "3 days");
  }
  const { applyMinimumReleaseAgeToDigestUpdate } = require(
    path.join(base, "workers/repository/process/lookup/digest.js")
  );
  const now = new Date().toISOString();
  for (const timestamp of [now, undefined]) {
    const digest = {updateType: "digest"};
    await applyMinimumReleaseAgeToDigestUpdate(digest, baseImage.policy, {}, true, timestamp);
    assert.notEqual(digest.pendingChecks, true);
  }
  const initialPin = {updateType: "pinDigest"};
  await applyMinimumReleaseAgeToDigestUpdate(initialPin, baseImage.policy, {}, true, now);
  assert.equal(initialPin.pendingChecks, true);
  const { getPkgReleases, getDigest } = require(path.join(base, "modules/datasource/index.js"));
  const live = await getPkgReleases(build.policy);
  assert(live.releases.some(row => row.version === build.dep.currentValue && row.releaseTimestamp));
  assert(live.releases.every(row => row.version.startsWith("6.1.") && row.version.endsWith(".fc45")));
  const baseDigest = await getDigest(baseImage.policy, baseImage.dep.currentValue);
  assert.match(baseDigest, /^sha256:[a-f0-9]{64}$/);
  const { lookupUpdates } = require(path.join(base, "workers/repository/process/lookup/index.js"));
  // Use a historical stable rebuild to exercise ordering independently of today's greatest patch.
  const historical = { ...build.policy, currentValue: "6.1.0-1.fc45", allowedVersions: "/^6[.]1[.]0-/" };
  const rebuild = (await lookupUpdates(historical)).unwrap();
  assert(rebuild.ok);
  assert.deepEqual(rebuild.val.warnings, []);
  assert.equal(rebuild.val.updates.length, 1);
  const update = rebuild.val.updates[0];
  assert.equal(update.updateType, "patch");
  assert.equal(update.newValue, "6.1.0-2.fc45");
  const imageLookup = (await lookupUpdates(baseImage.policy)).unwrap();
  assert(imageLookup.ok);
  const imageUpdate = imageLookup.val.updates.find(row => row.updateType === "digest");
  if (baseDigest !== baseImage.dep.currentDigest) {
    assert.equal(imageUpdate?.newDigest, baseDigest);
    assert.notEqual(imageUpdate?.pendingChecks, true);
  }
  const updateScratch = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "podman-rpm-replacement-"));
  try {
    const seeded = pins.replace(build.dep.currentValue, historical.currentValue);
    fs.mkdirSync(path.join(updateScratch, "scripts"));
    fs.writeFileSync(path.join(updateScratch, pinsFile), seeded);
    require(path.join(base, "config/global.js")).GlobalConfig.set({localDir: updateScratch});
    const historicalDep = regex.extractPackageFile(seeded, pinsFile, build.manager).deps[build.depIndex];
    const proposed = await require(path.join(base, "workers/repository/update/branch/auto-replace.js")).doAutoReplace({
      ...build.manager, ...historicalDep, ...update, manager: "regex", depIndex: build.depIndex, packageFile: pinsFile
    }, seeded, false);
    assert.equal(proposed, seeded.replace(historical.currentValue, update.newValue));
    assert(proposed.includes('PODMAN_NATIVE_VERSION="v${PODMAN_NATIVE_RPM_BUILD%%-*}"'));
  } finally {
    require(path.join(base, "config/global.js")).GlobalConfig.set({localDir: root});
    fs.rmSync(updateScratch, {recursive: true, force: true});
  }
  const nativeProof = {build: build.dep.currentValue, releases: live.releases.map(row => row.version),
    rebuild: {from: historical.currentValue, to: update.newValue}, baseDigest, currentBaseDigest: baseImage.dep.currentDigest,
    digestRefresh: {automerge: refresh.automerge, minimumReleaseAge: refresh.minimumReleaseAge,
      automergeType: refresh.automergeType, platformAutomerge: refresh.platformAutomerge}};
  console.log(JSON.stringify({ runtime: pin.image, consumerRevision: revision, declaration: file, consumerNodeRows: actual, coverageOwners: coverageRows.length, coverageReplacement: true, obsoleteCoverageOwners: 0, coverageProof: {
    rawDependency: coverageDep, normalizedDependency: normalizedCoverage,
    normalizationModuleSha256: require("node:crypto").createHash("sha256").update(fs.readFileSync(normalizationPath)).digest("hex"),
    effective: { enabled: coveragePolicy.enabled, minimumReleaseAge: coveragePolicy.minimumReleaseAge,
      automerge: coveragePolicy.automerge, dependencyDashboardApproval: coveragePolicy.dependencyDashboardApproval,
      groupName: coveragePolicy.groupName ?? null }, unnormalizedEnabled: unnormalizedPolicy.enabled
  }, nativeProof, producerCompositeLookupProof: "separate central593 qualification; no fabricated skipReason or consumer dynamic row" }));
})().catch((error) => { console.error(error); process.exit(1); });
"""
        result = subprocess.run(
            [node, "-e", script, str(runtime), str(ROOT), str(shared.parent)],
            env={**os.environ, "LOG_LEVEL": "error"},
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        proof = json.loads(result.stdout)
        self.assertEqual(proof["consumerNodeRows"], {"nativeRows": [], "customRows": []})
        self.assertEqual(proof["coverageOwners"], 1)
        self.assertTrue(proof["coverageReplacement"])
        self.assertEqual(proof["obsoleteCoverageOwners"], 0)
        print(json.dumps(proof, sort_keys=True))

    def test_native_owner_check_requires_an_explicit_existing_cache(self) -> None:
        import boxferry_ci
        from boxferry_ci import renovate_runtime

        shared = Path(boxferry_ci.__file__).resolve().parents[2]
        with (
            tempfile.TemporaryDirectory(prefix="podman native cache boundary ") as temporary,
            patch.object(renovate_runtime, "_verify") as verify,
            patch.object(renovate_runtime, "run_command") as command,
        ):
            for provided in (None, str(Path(temporary) / "absent"), temporary):
                with self.subTest(provided=provided), self.assertRaises(ValueError):
                    verified_renovate_cache(shared, provided)
            (Path(temporary) / "source-image.txt").write_text("untrusted image identity\n")
            with self.assertRaises(ValueError):
                verified_renovate_cache(shared, temporary)
            verify.assert_not_called()
            command.assert_not_called()
        environment = dict(os.environ)
        environment.pop("BOXFERRY_RENOVATE_PACKAGE", None)
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--native"],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--native requires BOXFERRY_RENOVATE_PACKAGE", result.stderr)

    def test_file_tool_wrapper_forwards_destination_and_preserves_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="podman tools ") as temporary:
            root = Path(temporary)
            scripts = root / "scripts"
            scripts.mkdir()
            names = ("install-host-tools.sh", "install-file-tools.sh")
            for name in names:
                shutil.copyfile(ROOT / "scripts" / name, scripts / name)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            interpreter = fake_bin / "python3"
            interpreter.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "print(json.dumps(sys.argv[1:]))\n"
                "raise SystemExit(int(os.environ.get('TOOL_STATUS', '0')))\n"
            )
            interpreter.chmod(0o755)
            environment = {**os.environ, "PATH": str(fake_bin) + os.pathsep + os.environ["PATH"]}
            for name in names:
                wrapper = scripts / name
                for arguments, destination in (
                    ([], "/usr/local/bin"),
                    ([str(root / "destination spaces")], str(root / "destination spaces")),
                ):
                    with self.subTest(entrypoint=name, arguments=arguments):
                        result = subprocess.run(
                            ["bash", str(wrapper), *arguments],
                            env=environment,
                            capture_output=True,
                            text=True,
                            check=False,
                            timeout=10,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(
                            json.loads(result.stdout),
                            [
                                str(scripts / "shared-ci.py"),
                                "tools",
                                "--destination",
                                destination,
                                "--tools",
                                "tombi",
                                "shfmt",
                                "shellcheck",
                                "hadolint",
                                "actionlint",
                                "lychee",
                            ],
                        )
                failed = subprocess.run(
                    ["bash", str(wrapper)],
                    env={**environment, "TOOL_STATUS": "23"},
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(failed.returncode, 23)
                invalid = subprocess.run(
                    ["bash", str(wrapper), "one", "two"],
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(invalid.returncode, 2)
                self.assertEqual(invalid.stdout, "")

    def test_trusted_service_and_candidate_receipt_reader_have_separate_authority(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        reader = workflow_job(workflow, "lockfile-release-age")
        for required in (
            "actions: read",
            "contents: read",
            "statuses: read",
            "shared-dependency-wait.yml@",
            "candidate_sha: ${{ github.sha }}",
            "automation_sha:",
            f"policy_sha: {BASE_OUTPUT}",
            f"binding_mode: {MODE_INPUT}",
        ):
            self.assertIn(required, reader)
        for forbidden in (
            "actions: write",
            "statuses: write",
            "steps:",
            "boxferry_ci dependencies",
            "boxferry_ci.eligibility service",
            "boxferry_ci.eligibility wait",
        ):
            self.assertNotIn(forbidden, reader)
        service = (ROOT / ".github/workflows/dependency-eligibility.yml").read_text()
        require_eligibility_service_permissions(service)
        for before, after in (
            ("permissions: {}\n", "permissions: write-all\n"),
            ("permissions: {}\n", "permissions:\n  contents: read\n"),
            ("      pull-requests: write\n", "      pull-requests: read\n"),
            ("      checks: read\n", ""),
            ("      statuses: write\n", "      statuses: write\n\n      issues: write\n"),
        ):
            changed = service.replace(before, after, 1)
            self.assertNotEqual(changed, service)
            with self.subTest(before=before), self.assertRaises(ValueError):
                require_eligibility_service_permissions(changed)
        for required in (
            "schedule:",
            "workflow_run:",
            "workflows: [CI]",
            "types: [requested, completed]",
            "cache-mode: none",
            "actions: write",
            "contents: read",
            "checks: read",
            "pull-requests: write",
            "statuses: write",
            "shared-dependency-eligibility.yml@",
            "automation-sha:",
        ):
            self.assertIn(required, service)
        for forbidden in ("steps:", "pull_request:", "pull_request_target:"):
            self.assertNotIn(forbidden, service)

    def test_admission_uses_trusted_base_A_while_candidate_proposes_B(self) -> None:
        import boxferry_ci
        from boxferry_ci.admission import AdmissionContext, AdmissionError, resolve_admission

        shared = Path(boxferry_ci.__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location(
            "shared_admission", shared / "tests/test_admission.py"
        )
        assert spec is not None and spec.loader is not None
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        implementation, trusted = Path("/fixture/proposed-B"), Path("/fixture/trusted-base")
        for event in ("pull_request", "merge_group"):
            git = fixture.GitFixture(implementation, trusted)
            context = AdmissionContext(
                event=event,
                repository="Strukturpiloten/podman-lens",
                candidate_sha=fixture.CANDIDATE,
                automation_sha=fixture.PROPOSED_AUTOMATION,
                policy_sha=fixture.POLICY,
                tested_sha=fixture.CANDIDATE,
                pr_base_sha=fixture.POLICY if event == "pull_request" else "",
                queue_base_sha=fixture.POLICY if event == "merge_group" else "",
            )
            # The candidate's proposed manifest is deliberately B; only the trusted Git blob authorizes A.
            git.files[implementation] = {
                fixture.MANIFEST_PATH: (
                    b"100644",
                    fixture.manifest(revision=fixture.PROPOSED_AUTOMATION),
                )
            }
            selection = resolve_admission(context, implementation, trusted, reader=git)
            self.assertEqual(selection.status, "required")
            self.assertEqual(selection.policy_automation_sha, fixture.OLD_AUTOMATION)
            self.assertEqual(selection.proposed_automation_sha, fixture.PROPOSED_AUTOMATION)
            self.assertEqual(selection.candidate_sha, fixture.CANDIDATE)
            self.assertFalse(
                any(root == implementation and args[0] != "rev-parse" for root, args in git.calls)
            )
            del git.files[trusted][fixture.MANIFEST_PATH]
            with self.assertRaisesRegex(AdmissionError, "prerequisite"):
                resolve_admission(context, implementation, trusted, reader=git)
            git.files[trusted][fixture.MANIFEST_PATH] = (b"120000", fixture.manifest())
            with self.assertRaisesRegex(AdmissionError, "regular tracked file"):
                resolve_admission(context, implementation, trusted, reader=git)
        for event in ("push", "workflow_dispatch", "workflow_call"):
            git = fixture.GitFixture(implementation, trusted)
            context = AdmissionContext(
                event=event,
                repository="Strukturpiloten/podman-lens",
                candidate_sha=fixture.CANDIDATE,
                automation_sha=fixture.PROPOSED_AUTOMATION,
                policy_sha=fixture.CANDIDATE,
                tested_sha=fixture.CANDIDATE,
            )
            selection = resolve_admission(context, implementation, trusted, reader=git)
            self.assertEqual(selection.status, "not-applicable")
            self.assertIsNone(selection.policy_automation_sha)
            self.assertFalse(any(root == trusted for root, _ in git.calls))

    def test_interface1_frontloader_A_delegates_to_selected_core_B(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "podman_frontloader_A", ROOT / "scripts/shared-ci.py"
        )
        assert spec is not None and spec.loader is not None
        loader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(loader)
        self.assertEqual(loader.INTERFACE, 1)
        self.assertEqual(loader.REPOSITORY, "Strukturpiloten/boxferry")
        with tempfile.TemporaryDirectory(prefix="podman-interface1-") as temporary:
            consumer = Path(temporary) / "consumer"
            (consumer / ".github").mkdir(parents=True)
            manifest = {
                "schema": 1,
                "repository": "Strukturpiloten/boxferry",
                "revision": "b" * 40,
                "policy": "scripts/validation-policy.json",
                "interface": 1,
            }
            config = consumer / ".github/automation.json"
            config.write_text(json.dumps(manifest))
            project = Path(temporary) / "verified-project-B/automation"
            core = project / "src/boxferry_ci/bootstrap.py"
            core.parent.mkdir(parents=True)
            core.write_text(
                "import json\n"
                "def run_project(repository_root, project, arguments):\n"
                "    record = {'selected_core': 'B', 'project': str(project), 'argv': arguments}\n"
                "    (repository_root / 'delegation.json').write_text(json.dumps(record))\n"
                "    return 29\n"
            )
            with (
                patch.object(loader, "__file__", str(consumer / "scripts/shared-ci.py")),
                patch.object(loader, "prepare_implementation", return_value=project) as verified,
                patch("sys.stderr", new_callable=io.StringIO) as diagnostic,
            ):
                self.assertEqual(loader.main(["plan"]), 29)
                verified.assert_called_once_with(consumer, "b" * 40)
                record = json.loads((consumer / "delegation.json").read_text())
                self.assertEqual(record["selected_core"], "B")
                self.assertEqual(record["project"], str(project))
                self.assertEqual(record["argv"], ["plan"])
                core.write_text("# This proposed core does not implement interface 1.\n")
                self.assertEqual(loader.main(["plan"]), 2)
                verified.reset_mock()
                manifest["interface"] = 2
                config.write_text(json.dumps(manifest))
                self.assertEqual(loader.main(["plan"]), 2)
                verified.assert_not_called()
                self.assertIn("lacks interface-1 run_project", diagnostic.getvalue())
                self.assertIn("unsupported shared automation interface", diagnostic.getvalue())

    def test_interface1_archive_retains_exact_cargo_metadata_as_nonexecuting_data(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "podman_archive_frontloader", ROOT / "scripts/shared-ci.py"
        )
        assert spec is not None and spec.loader is not None
        loader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(loader)
        revision = "b" * 40
        with tempfile.TemporaryDirectory(prefix="podman-archive-metadata-") as temporary:
            root = Path(temporary)
            archive = shared_archive_fixture()

            def git(_directory: Path, *arguments: str, binary: bool = False) -> bytes | str:
                if arguments[0] == "archive":
                    self.assertTrue(binary)
                    self.assertEqual(
                        arguments,
                        (
                            "archive",
                            "--format=tar",
                            revision,
                            "automation",
                            "renovate-presets",
                            ".devcontainer/Dockerfile",
                        ),
                    )
                    return archive
                return revision if arguments[0] == "rev-parse" else ""

            with patch.object(loader, "run_git", side_effect=git):
                project = loader.prepare_implementation(root, revision)
            self.assertTrue((project / "pyproject.toml").is_file())
            self.assertTrue((project / "uv.lock").is_file())
            self.assertTrue((project.parent / "renovate-presets/common.json").is_file())
            metadata = project.parent / ".devcontainer/Dockerfile"
            self.assertEqual(metadata.read_bytes(), b"ARG CARGO_DENY_VERSION=9.8.7\nRUN false\n")
            self.assertEqual(metadata.stat().st_mode & 0o777, 0o644)
            self.assertEqual(list(metadata.parent.iterdir()), [metadata])

    def test_interface1_archive_rejects_missing_foreign_and_linked_metadata(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "podman_archive_negative_frontloader", ROOT / "scripts/shared-ci.py"
        )
        assert spec is not None and spec.loader is not None
        loader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(loader)
        revision = "b" * 40
        for path, kind, expected in (
            (None, tarfile.REGTYPE, "no regular Cargo tool metadata"),
            (".devcontainer/devcontainer.json", tarfile.REGTYPE, "unsafe member"),
            (".devcontainer/Dockerfile", tarfile.SYMTYPE, "unsafe member"),
            (".devcontainer/../Dockerfile", tarfile.REGTYPE, "unsafe member"),
        ):
            with self.subTest(path=path, kind=kind), tempfile.TemporaryDirectory() as temporary:
                archive = shared_archive_fixture(path, kind)

                def git(_directory: Path, *arguments: str, binary: bool = False) -> bytes | str:
                    if binary:
                        return archive
                    return revision if arguments[0] == "rev-parse" else ""

                with (
                    patch.object(loader, "run_git", side_effect=git),
                    self.assertRaisesRegex(loader.BootstrapError, expected),
                ):
                    loader.prepare_implementation(Path(temporary), revision)

    def test_selected_core_owns_its_uv_and_locked_project_execution(self) -> None:
        from boxferry_ci import bootstrap

        consumer, selected = Path("/fixture/consumer"), Path("/fixture/implementation-B/automation")
        with (
            patch.object(
                bootstrap,
                "load_config",
                return_value={"policy": "scripts/validation-policy.json", "revision": "b" * 40},
            ),
            patch.object(bootstrap, "ensure_uv", return_value=Path("/fixture/verified-B/uv")) as uv,
            patch.object(bootstrap.subprocess, "call", return_value=31) as execute,
        ):
            self.assertEqual(bootstrap.run_project(consumer, selected, ["plan"]), 31)
        uv.assert_called_once_with(selected, consumer / "target/boxferry-automation/tools")
        argv = execute.call_args.args[0]
        self.assertEqual(argv[0], "/fixture/verified-B/uv")
        self.assertEqual(argv[argv.index("--project") + 1], str(selected))
        self.assertIn("--locked", argv)
        self.assertEqual(
            argv[-5:],
            [
                "plan",
                "--repository-root",
                str(consumer),
                "--config",
                str(consumer / "scripts/validation-policy.json"),
            ],
        )

    def test_all_shared_references_bind_one_immutable_revision(self) -> None:
        manifest = json.loads((ROOT / ".github/automation.json").read_text())
        self.assertEqual(set(manifest), {"schema", "repository", "revision", "policy", "interface"})
        self.assertEqual(manifest["repository"], "Strukturpiloten/boxferry")
        self.assertEqual(manifest["schema"], 1)
        self.assertEqual(manifest["interface"], 1)
        self.assertEqual(manifest["policy"], "scripts/validation-policy.json")
        self.assertRegex(manifest["revision"], r"^[a-f0-9]{40}$")
        renovate = json.loads((ROOT / ".github/renovate.json").read_text())
        self.assertEqual(
            renovate["extends"],
            [
                f"github>Strukturpiloten/boxferry//renovate-presets/{name}#{manifest['revision']}"
                for name in ("common", "rust")
            ],
        )
        references = []
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            references.extend(
                re.findall(
                    r"Strukturpiloten/boxferry/\.github/workflows/shared-[^@\s]+@([^\s]+)",
                    path.read_text(),
                )
            )
        self.assertEqual(
            {
                match
                for path in (ROOT / ".github/workflows").glob("*.yml")
                for match in re.findall(
                    r"boxferry/\.github/workflows/(shared-[^@\s]+)@", path.read_text()
                )
            },
            {
                "shared-rust-ci.yml",
                "shared-validation-plan.yml",
                "shared-rust-dependencies.yml",
                "shared-rust-semver.yml",
                "shared-dependency-wait.yml",
                "shared-dependency-eligibility.yml",
                "shared-release-prepare.yml",
                "shared-release-inventory.yml",
                "shared-release-validation.yml",
                "shared-devcontainer-validation.yml",
                "shared-devcontainer-updates.yml",
            },
        )
        self.assertGreaterEqual(len(references), 8)
        self.assertTrue(all(reference == manifest["revision"] for reference in references))
        # Checkout refs and explicit callee inputs must advance with the manifest/presets.
        # Reusable workflow uses alone do not bind the code executed by local/shared loaders.
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            source = path.read_text()
            bindings = re.findall(
                r"(?m)^\s*(?:automation_sha|automation-sha|AUTOMATION_SHA|ref): "
                r"([a-f0-9]{40})(?:\s|$)",
                source,
            )
            with self.subTest(workflow=path.name):
                self.assertTrue(all(binding == manifest["revision"] for binding in bindings))

    def test_registered_source_plan_and_reader_bind_the_actual_caller(self) -> None:
        manifest = json.loads((ROOT / ".github/automation.json").read_text())
        revision = manifest["revision"]
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        caller_shape(ci.encode(), revision)
        reader_shape(ci.encode(), revision)
        self.assertIn("\nname: CI\n", ci)
        plan = workflow_job(ci, "validation-plan")
        self.assertIn(
            "    permissions:\n      contents: read\n      actions: read\n    uses:", plan
        )
        self.assertIn(f"      config_path: {manifest['policy']}\n", plan)
        reader = workflow_job(ci, "lockfile-release-age")
        self.assertIn(
            "    permissions:\n      actions: read\n      contents: read\n      statuses: read\n    uses:",
            reader,
        )
        gate = workflow_job(ci, "pr-gate")
        self.assertIn(
            "HEAD_SHA: ${{ needs.validation-plan.outputs.source_head_sha || "
            "github.event.pull_request.head.sha || github.event.merge_group.head_sha || github.sha }}",
            gate,
        )
        self.assertIn(
            "PLAN_AUTOMATION_SHA: ${{ needs.validation-plan.outputs.automation_sha }}", gate
        )
        self.assertIn('test "${PLAN_AUTOMATION_SHA}" = "${AUTOMATION_SHA}"', gate)
        intent = workflow_job(ci, "api-release-type")
        self.assertIn(f"QUEUE_BASE_SHA: {BASE_OUTPUT}\n", intent)
        # Pin-only transitions must still fit the trusted source-slot replacement contract.
        successor = "b" * 40 if revision != "b" * 40 else "a" * 40
        advanced = expected_ci_upgrade(ci.encode(), revision, successor)
        self.assertEqual(advanced, ci.replace(revision, successor).encode())
        assert advanced is not None
        caller_shape(advanced, successor)
        reader_shape(advanced, successor)

    def test_devcontainer_cargo_installs_follow_candidate_toolchain_changes(self) -> None:
        python_executable, bash_executable = shutil.which("python3"), shutil.which("bash")
        assert python_executable is not None and bash_executable is not None
        image = (ROOT / ".devcontainer/Dockerfile").read_text()
        block = re.search(
            r"RUN --mount=type=cache,target=/usr/local/cargo/registry \\\n"
            r"(.*?)\n# Bootstrap only",
            image,
            re.DOTALL,
        )
        assert block is not None
        declarations = dict(re.findall(r"^ARG ([A-Z_]+)=([^\n]+)$", image, re.MULTILINE))
        for channel, coverage_version in (
            ("9.7.6", declarations["CARGO_LLVM_COV_VERSION"]),
            ("9.7.7", "99.7.3"),
        ):
            with (
                self.subTest(channel=channel, coverage_version=coverage_version),
                tempfile.TemporaryDirectory(prefix="podman rust install ") as temporary,
            ):
                root = Path(temporary)
                binary = root / "bin"
                binary.mkdir()
                metadata = root / "rust-toolchain.toml"
                metadata.write_text(f'[toolchain]\nchannel = "{channel}"\n')
                log = root / "commands"
                mock = binary / "mock"
                mock.write_text(
                    '#!/bin/bash\nset -Eeuo pipefail\nprintf "%s %s\\n" "${0##*/}" "$*" >> "${INSTALL_LOG}"\n'
                )
                mock.chmod(0o755)
                for name in ("cargo", "rustup"):
                    (binary / name).symlink_to(mock)
                (binary / "python3").symlink_to(python_executable)
                script = block[1].replace(
                    "/opt/podman-lens-tooling/rust-toolchain.toml", str(metadata)
                )
                result = subprocess.run(
                    [bash_executable, "-c", script],
                    env={
                        **os.environ,
                        **declarations,
                        "CARGO_LLVM_COV_VERSION": coverage_version,
                        "PATH": str(binary),
                        "INSTALL_LOG": str(log),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = log.read_text().splitlines()
                self.assertEqual(len(calls), 6)
                self.assertEqual(
                    calls[0],
                    f"rustup toolchain install {channel} --profile minimal --component clippy --component rustfmt --component llvm-tools-preview",
                )
                self.assertEqual(calls[1], f"rustup default {channel}")
                self.assertEqual(
                    calls[3],
                    f"cargo +{channel} install --locked --version {coverage_version} cargo-llvm-cov",
                )
                self.assertTrue(
                    all(
                        call.startswith(f"cargo +{channel} install --locked --version ")
                        for call in calls[2:]
                    )
                )

    def test_devcontainer_probes_selected_versions_help_and_installed_compiler(self) -> None:
        python_executable, bash_executable = shutil.which("python3"), shutil.which("bash")
        assert python_executable is not None and bash_executable is not None
        source = (ROOT / ".devcontainer/verify-tools.sh").read_text()
        tools = re.search(r"tools=\((.*?)\)\n", source, re.DOTALL)
        assert tools is not None
        image = (ROOT / ".devcontainer/Dockerfile").read_text()
        node_release = re.search(r"# release: ([0-9.]+)-", image)
        assert node_release is not None
        node_version = node_release[1]
        provider_environment = dict(
            value.split("=", 1)
            for value in devcontainer_validation._runtime_environment(
                devcontainer_validation.validate_configuration(ROOT, "podman-lens"),
                {},
                "podman-lens",
            )
        )
        self.assertNotIn("PODMAN_LENS_NODE_TOOLS_ROOT", provider_environment)
        for case in (
            "valid",
            "valid_explicit_root",
            "wrong_node_root",
            "wrong_ruff",
            "wrong_node",
            "missing_ty",
            "help_failure",
            "wrong_authority",
            "node_failure",
            "wrong_rust",
            "bare_node_image",
            "mismatched_node_tag",
        ):
            with (
                self.subTest(case=case),
                tempfile.TemporaryDirectory(prefix="podman image probe ") as temporary,
            ):
                root = Path(temporary)
                repository, tooling, binary = root / "repository", root / "tooling", root / "bin"
                for directory in (
                    repository / "scripts",
                    repository / ".devcontainer",
                    repository / ".github",
                    tooling / ".github",
                    binary,
                ):
                    directory.mkdir(parents=True)
                # Image lifecycle must never fall back to the contributor dispatcher.
                (repository / "scripts/node-tool.sh").write_text("exit 97\n")
                retained_helper = tooling / "boxferry-node-tools.py"
                retained_helper.write_text(
                    "import os, sys\n"
                    "with open(os.environ['PROBE_LOG'], 'a') as log:\n"
                    " log.write(' '.join(sys.argv[1:]) + '\\n')\n"
                    + ("raise SystemExit(17)\n" if case == "node_failure" else "")
                )
                manifest = json.loads((ROOT / ".github/automation.json").read_text())
                (repository / ".github/automation.json").write_text(json.dumps(manifest))
                retained = (
                    {**manifest, "revision": "b" * 40} if case == "wrong_authority" else manifest
                )
                (tooling / ".github/automation.json").write_text(json.dumps(retained))
                project = (
                    tooling / "target/boxferry-automation" / manifest["revision"] / "automation"
                )
                project.mkdir(parents=True)
                # Synthetic authority versions deliberately differ from installed host tools.
                (project / "pyproject.toml").write_text(
                    '[tool.uv]\nrequired-version = "==9.8.1"\n'
                    '[dependency-groups]\ndev = ["ruff==9.8.2", "ty==9.8.3"]\n'
                )
                (repository / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "9.7.6"\n')
                candidate_image = image
                if case == "bare_node_image":
                    candidate_image = re.sub(
                        r"(FROM docker\.io/library/node):[^@\s]+@", r"\1@", image, count=1
                    )
                elif case == "mismatched_node_tag":
                    candidate_image = re.sub(
                        r"(FROM docker\.io/library/node):[^@\s]+@",
                        r"\1:99-mismatched@",
                        image,
                        count=1,
                    )
                (repository / ".devcontainer/Dockerfile").write_text(candidate_image)
                verifier = repository / ".devcontainer/verify-tools.sh"
                self.assertEqual(source.count('tooling_root="/opt/podman-lens-tooling"'), 1)
                verifier.write_text(
                    source.replace(
                        'tooling_root="/opt/podman-lens-tooling"', f'tooling_root="{tooling}"'
                    ).replace(
                        "/opt/podman-lens-file-tools/boxferry-node-tools.py", str(retained_helper)
                    )
                )
                mock = binary / "mock"
                mock.write_text(
                    "#!/bin/bash\nset -Eeuo pipefail\n"
                    'name="${0##*/}"\n'
                    'printf "%s %s\\n" "${name}" "$*" >> "${PROBE_LOG}"\n'
                    'if [[ "$*" == --help ]]; '
                    'then [[ "${PROBE_CASE}" != help_failure ]]; exit; fi\n'
                    'if [[ "${PROBE_CASE}" == "wrong_${name}" && "$*" == '
                    '--version ]]; then printf "%s 0.0.0\\n" "${name}"; exit; fi\n'
                    'case "${name}:$*" in\n'
                    '  uv:--version) printf "uv 9.8.1\\n" ;;\n'
                    '  ruff:--version) printf "ruff 9.8.2\\n" ;;\n'
                    '  ty:--version) printf "ty 9.8.3\\n" ;;\n'
                    f'  node:--version) printf "v{node_version}\\n" ;;\n'
                    "  rustup:component\\ list*) "
                    'printf "llvm-tools-x86_64-unknown-linux-gnu\\n" ;;\n'
                    "  rustup:run\\ 9.7.6\\ rustc\\ --version)\n"
                    '    if [[ "${PROBE_CASE}" == wrong_rust ]]; then printf "rustc 0.0.0 (fixture)\\n"'
                    '; else printf "rustc 9.7.6 (fixture)\\n"; fi ;;\n'
                    "esac\n"
                )
                mock.chmod(0o755)
                for name in tools[1].split():
                    (binary / name).symlink_to(python_executable if name == "python3" else mock)
                for name in ("bash", "dirname", "chmod", "grep", "id"):
                    executable = shutil.which(name)
                    assert executable is not None
                    (binary / name).symlink_to(executable)
                if case == "missing_ty":
                    (binary / "ty").unlink()
                environment = {
                    **provider_environment,
                    "PATH": str(binary),
                    "PROBE_LOG": str(root / "probe.log"),
                    "PROBE_CASE": case,
                }
                if case == "valid_explicit_root":
                    environment["PODMAN_LENS_NODE_TOOLS_ROOT"] = "/opt/podman-lens-file-tools"
                elif case == "wrong_node_root":
                    environment["PODMAN_LENS_NODE_TOOLS_ROOT"] = "/tmp/untrusted"
                for name in ("CARGO_HOME", "CARGO_TARGET_DIR", "GH_CONFIG_DIR"):
                    directory = root / name
                    directory.mkdir()
                    environment[name] = str(directory)
                result = subprocess.run(
                    [bash_executable, str(verifier)],
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(
                    result.returncode == 0,
                    case in {"valid", "valid_explicit_root"},
                    result.stdout + result.stderr,
                )
                if case in {"valid", "valid_explicit_root"}:
                    calls = (root / "probe.log").read_text().splitlines()
                    self.assertIn(
                        f"image-node-tool --repository-root {repository} --cwd {repository} prettier --version",
                        calls,
                    )
                    for name in ("uv", "ruff", "ty", "node"):
                        self.assertIn(f"{name} --version", calls)
                        self.assertIn(f"{name} --help", calls)
                    self.assertIn("rustup run 9.7.6 rustc --version", calls)
                else:
                    self.assertNotIn("tooling is ready", result.stdout)


class CandidateCoverageContract(unittest.TestCase):
    """Exercise the selected shared verifier with this consumer's real recipe."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.candidate = self.root / "candidate"
        (self.candidate / ".devcontainer").mkdir(parents=True)
        self.metadata = self.candidate / cargo_tools.DOCKERFILE
        self.metadata.write_text((ROOT / cargo_tools.DOCKERFILE).read_text())
        shutil.copyfile(ROOT / "rust-toolchain.toml", self.candidate / "rust-toolchain.toml")
        self.selection = cargo_tools.select(
            self.candidate, "cargo-llvm-cov", require_candidate=True
        )

    def test_candidate_metadata_owns_version_without_producer_fallback(self) -> None:
        original = self.metadata.read_text()
        fallback = self.root / "producer"
        (fallback / ".devcontainer").mkdir(parents=True)
        (fallback / cargo_tools.DOCKERFILE).write_text(original)
        changed = original.replace(
            f"ARG CARGO_LLVM_COV_VERSION={self.selection.version}",
            "ARG CARGO_LLVM_COV_VERSION=99.7.3",
        )
        self.metadata.write_text(changed)
        selected = cargo_tools.select(
            self.candidate, "cargo-llvm-cov", fallback, require_candidate=True
        )
        self.assertEqual(selected.version, "99.7.3")
        for invalid in (
            "",
            original + "\nARG CARGO_LLVM_COV_VERSION=99.7.3\n",
            changed.replace("=99.7.3", "=latest"),
            original.replace("depName=cargo-llvm-cov", "depName=unrelated"),
        ):
            self.metadata.write_text(invalid)
            with self.subTest(invalid=invalid), self.assertRaises(ContractError):
                cargo_tools.select(
                    self.candidate, "cargo-llvm-cov", fallback, require_candidate=True
                )
        self.metadata.unlink()
        with self.assertRaisesRegex(ContractError, "candidate Dockerfile"):
            cargo_tools.select(self.candidate, "cargo-llvm-cov", fallback, require_candidate=True)

    def test_dispatch_version_channel_and_cargo_home_precedence(self) -> None:
        binary = self.root / "bin"
        binary.mkdir()

        def executable(name: str, script: str) -> Path:
            path = binary / name
            path.write_text("#!/bin/sh\nset -eu\n" + script)
            path.chmod(0o755)
            return path

        executable(
            "cargo",
            '[ "$RUSTUP_TOOLCHAIN" = "$TEST_COVERAGE_CHANNEL" ]\n'
            'if [ "$1" = --version ]; then printf "cargo %s (fixture)\\n" "$RUSTUP_TOOLCHAIN"; '
            'else exec cargo-llvm-cov "$@"; fi\n',
        )
        rustc = executable(
            "rustc",
            '[ "$RUSTUP_TOOLCHAIN" = "$TEST_COVERAGE_CHANNEL" ]\n'
            'printf "rustc %s (fixture)\\n" "$RUSTUP_TOOLCHAIN"\n',
        )
        executable("rustup", "exit 0\n")
        plugin = executable(
            "cargo-llvm-cov",
            '[ "$1" = llvm-cov ] && [ "$2" = --version ]\n'
            f"printf 'cargo-llvm-cov {self.selection.version}\\n'\n",
        )
        environment = {
            "PATH": str(binary),
            "CARGO_HOME": str(self.root / "cargo-home"),
            "RUSTUP_TOOLCHAIN": "ambient-toolchain",
            "TEST_COVERAGE_CHANNEL": self.selection.rust_channel,
        }
        self.assertEqual(cargo_tools.verify(self.selection, self.candidate, environment), plugin)
        later = self.root / "later"
        later.mkdir()
        wrong = later / plugin.name
        wrong.write_text("#!/bin/sh\nprintf 'cargo-llvm-cov 99.7.3\\n'\n")
        wrong.chmod(0o755)
        environment["PATH"] += os.pathsep + str(later)
        self.assertEqual(cargo_tools.verify(self.selection, self.candidate, environment), plugin)
        with self.assertRaisesRegex(ContractError, "declared"):
            cargo_tools.verify(
                self.selection,
                self.candidate,
                {**environment, "PATH": str(later) + os.pathsep + environment["PATH"]},
            )
        shadow = Path(environment["CARGO_HOME"]) / "bin" / plugin.name
        shadow.parent.mkdir(parents=True)
        shutil.copyfile(plugin, shadow)
        with self.assertRaisesRegex(ContractError, "Cargo home shadows"):
            cargo_tools.verify(self.selection, self.candidate, environment)
        shadow.unlink()
        for key in ("CARGO_ALIAS_LLVM_COV", "RUSTC"):
            with self.subTest(override=key), self.assertRaisesRegex(ContractError, "override"):
                cargo_tools.verify(self.selection, self.candidate, {**environment, key: "false"})
        rustc.write_text("#!/bin/sh\nprintf 'rustc 99.7.3 (fixture)\\n'\n")
        with self.assertRaisesRegex(ContractError, "candidate Rust"):
            cargo_tools.verify(self.selection, self.candidate, environment)


class MaintenanceProsePlanningContract(unittest.TestCase):
    """Real temporary Git evidence; no operational Git writes, tools or runtimes."""

    @staticmethod
    def fixture_git(root: Path, *arguments: str) -> str:
        if not root.name.startswith("podman-maintenance-prose-"):
            raise ValueError("Git fixture commands must stay in their owned temporary repository")
        environment = {
            key: value for key, value in os.environ.items() if not key.startswith("GIT_")
        }
        environment.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_SYSTEM=os.devnull,
            GIT_TERMINAL_PROMPT="0",
            GIT_AUTHOR_NAME="Podman fixture",
            GIT_AUTHOR_EMAIL="fixture@example.invalid",
            GIT_COMMITTER_NAME="Podman fixture",
            GIT_COMMITTER_EMAIL="fixture@example.invalid",
            GIT_AUTHOR_DATE="2000-01-01T00:00:00+00:00",
            GIT_COMMITTER_DATE="2000-01-01T00:00:00+00:00",
        )
        result = subprocess.run(
            [
                "git",
                "--no-replace-objects",
                "--literal-pathspecs",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "-c",
                "protocol.file.allow=never",
                *arguments,
            ],
            cwd=root,
            env=environment,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        return result.stdout.strip()

    @contextmanager
    def repository(self, *, omit: str | None = None) -> Generator[tuple[Path, Policy, str]]:
        with tempfile.TemporaryDirectory(prefix="podman-maintenance-prose-") as directory:
            root = Path(directory)
            for name in (
                "README.md",
                "docs/README.md",
                "CONTRIBUTING.md",
                "src/lib.rs",
                "docs/public/acquisition/index.md",
                "scripts/validation-policy.json",
            ):
                if name == omit:
                    continue
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            self.fixture_git(root, "init", "--template=", "--initial-branch=main")
            base = self.commit(root)
            policy = load_policy(root / "scripts/validation-policy.json")
            yield root, policy, base

    def commit(self, root: Path) -> str:
        self.fixture_git(root, "add", "--", ".")
        self.fixture_git(root, "commit", "--no-gpg-sign", "-m", "Authored planner fixture")
        return self.fixture_git(root, "rev-parse", "HEAD")

    def candidate(self, root: Path, base: str, event: str) -> tuple[str, str]:
        head = self.commit(root)
        if event in {"pull_request", "merge_group"}:
            self.fixture_git(root, "switch", "--detach", base)
            self.fixture_git(root, "merge", "--no-ff", "--no-edit", head)
        return head, self.fixture_git(root, "rev-parse", "HEAD")

    @staticmethod
    def plan(
        root: Path,
        policy: Policy,
        base: str,
        head: str,
        tested: str,
        event: str,
        *,
        complete: bool = False,
    ) -> dict[str, object]:
        return make_plan(
            root,
            policy,
            event=event,
            tested_sha=tested,
            base_sha=base,
            head_sha=head,
            policy_sha=base,
            base_ref=base,
            force_full=complete,
        )

    @staticmethod
    def outcomes(plan: dict[str, object], policy: Policy) -> dict[str, dict[str, Any]]:
        jobs = plan["jobs"]
        if not isinstance(jobs, dict):
            raise ValueError("real planner did not return a job map")
        needs: dict[str, dict[str, Any]] = {"validation-plan": {"result": "success"}}
        for job in policy.jobs:
            needs[job] = {"result": "success" if jobs[job] else "skipped"}
        return needs

    def require_real_gate(
        self,
        root: Path,
        policy: Policy,
        base: str,
        head: str,
        tested: str,
        event: str,
        plan: dict[str, object],
    ) -> None:
        expected = self.plan(root, policy, base, head, tested, event)
        self.assertIsNot(expected, plan)
        comparison = Comparison(event, str(plan["base_sha"]), str(plan["head_sha"]), tested)
        needs = self.outcomes(plan, policy)
        jobs = plan["jobs"]
        assert isinstance(jobs, dict)
        if jobs["devcontainer-validation"]:
            needs["devcontainer-validation"]["outputs"] = {"candidate_sha": tested}
        verify_devcontainer_gate(plan, needs, policy, comparison, expected_plan=expected)

    def test_actual_maintenance_prose_reaches_pr_queue_and_local_narrow_plans(self) -> None:
        self.assertEqual(POLICY.path_profiles, {"prose": ("README.md", "docs/README.md")})
        for name in ("README.md", "docs/README.md"):
            for event in ("pull_request", "merge_group", "local"):
                modes = ("committed", "staged", "unstaged") if event == "local" else ("committed",)
                for mode in modes:
                    with (
                        self.subTest(name=name, event=event, mode=mode),
                        self.repository() as fixture,
                    ):
                        root, policy, base = fixture
                        path = root / name
                        path.write_bytes(
                            path.read_bytes() + b"\nAuthored maintenance prose sentence.\n"
                        )
                        if mode == "committed":
                            head, tested = self.candidate(root, base, event)
                        else:
                            if mode == "staged":
                                self.fixture_git(root, "add", "--", name)
                            head = tested = base
                        plan = self.plan(root, policy, base, head, tested, event)
                        self.assertEqual(plan["profiles"], ["prose"])
                        jobs = plan["jobs"]
                        assert isinstance(jobs, dict)
                        self.assertEqual(
                            {job for job, selected in jobs.items() if selected},
                            {"documentation", "lockfile-release-age"},
                        )
                        self.assertFalse(jobs["rust"])
                        self.assertFalse(jobs["coverage"])
                        self.assertFalse(jobs["devcontainer-validation"])
                        self.require_real_gate(root, policy, base, head, tested, event, plan)

    def test_changed_code_unknown_mixed_and_ambiguous_content_select_full(self) -> None:
        for case in ("changed-code", "ambiguous", "unknown", "unlisted", "mixed"):
            for event in ("pull_request", "merge_group", "local"):
                with self.subTest(case=case, event=event), self.repository() as fixture:
                    root, policy, base = fixture
                    path = root / "README.md"
                    before = path.read_bytes()
                    if case == "changed-code":
                        path.write_bytes(before + b"\n```sh\nprintf fixture\n```\n")
                    elif case == "ambiguous":
                        path.write_bytes(before + b"\n> Ambiguous nested maintenance prose.\n")
                    elif case == "unknown":
                        unknown = root / "docs/internal/unknown.md"
                        unknown.parent.mkdir(parents=True)
                        unknown.write_text("Unknown prose path.\n")
                    elif case == "unlisted":
                        path = root / "CONTRIBUTING.md"
                        path.write_bytes(path.read_bytes() + b"\nUnlisted maintenance prose.\n")
                    else:
                        path.write_bytes(before + b"\nMaintenance prose.\n")
                        code = root / "src/lib.rs"
                        code.write_bytes(code.read_bytes() + b"\n// Mixed source fixture.\n")
                    head, tested = self.candidate(root, base, event)
                    plan = self.plan(root, policy, base, head, tested, event)
                    self.assertEqual(plan["profiles"], ["full"])
                    self.assertEqual(plan["jobs"], dict.fromkeys(policy.jobs, True))
                    self.require_real_gate(root, policy, base, head, tested, event, plan)

    def test_missing_before_or_after_maintenance_blob_remains_full(self) -> None:
        for operation in ("add", "delete"):
            for event in ("pull_request", "merge_group", "local"):
                omitted = "docs/README.md" if operation == "add" else None
                with (
                    self.subTest(operation=operation, event=event),
                    self.repository(omit=omitted) as fixture,
                ):
                    root, policy, base = fixture
                    target = root / "docs/README.md"
                    if operation == "add":
                        target.write_bytes((ROOT / "docs/README.md").read_bytes())
                    else:
                        target.unlink()
                    head, tested = self.candidate(root, base, event)
                    plan = self.plan(root, policy, base, head, tested, event)
                    self.assertEqual(plan["profiles"], ["full"])
                    self.require_real_gate(root, policy, base, head, tested, event, plan)

    def test_local_staged_code_cannot_hide_behind_prose_worktree(self) -> None:
        with self.repository() as (root, policy, base):
            path = root / "README.md"
            before = path.read_bytes()
            path.write_bytes(before + b"\n```sh\nprintf staged_code\n```\n")
            self.fixture_git(root, "add", "--", "README.md")
            path.write_bytes(before + b"\nOnly worktree prose remains visible.\n")
            plan = self.plan(root, policy, base, base, base, "local")
            self.assertEqual(plan["profiles"], ["full"])
            self.require_real_gate(root, policy, base, base, base, "local", plan)

    def test_queue_plan_uses_combined_tested_tree_and_public_guides_stay_targeted(self) -> None:
        with self.repository() as (root, policy, base):
            path = root / "README.md"
            path.write_bytes(path.read_bytes() + b"\nProposed maintenance prose.\n")
            head = self.commit(root)
            self.fixture_git(root, "switch", "--detach", base)
            code = root / "src/lib.rs"
            code.write_bytes(code.read_bytes() + b"\n// Other queued source fixture.\n")
            self.commit(root)
            self.fixture_git(root, "merge", "--no-ff", "--no-edit", head)
            tested = self.fixture_git(root, "rev-parse", "HEAD")
            plan = self.plan(root, policy, base, head, tested, "merge_group")
            self.assertEqual(plan["profiles"], ["full"])
            self.require_real_gate(root, policy, base, head, tested, "merge_group", plan)
        for event in ("pull_request", "merge_group", "local"):
            with self.subTest(event=event), self.repository() as (root, policy, base):
                guide = root / "docs/public/acquisition/index.md"
                guide.write_bytes(guide.read_bytes() + b"\nPublic guide prose.\n")
                path = root / "README.md"
                path.write_bytes(path.read_bytes() + b"\nMaintenance prose.\n")
                head, tested = self.candidate(root, base, event)
                plan = self.plan(root, policy, base, head, tested, event)
                self.assertEqual(plan["profiles"], ["executable-docs"])
                self.assertIn(
                    ("cargo", "test", "--locked", "--test", "public_guides"),
                    policy.local_commands["executable-docs"],
                )
                self.require_real_gate(root, policy, base, head, tested, event, plan)

    def test_real_narrow_gate_rejects_unexpected_outcomes_skips_and_candidate(self) -> None:
        for event in ("pull_request", "merge_group", "local"):
            with self.subTest(event=event), self.repository() as (root, policy, base):
                path = root / "README.md"
                path.write_bytes(path.read_bytes() + b"\nMaintenance prose.\n")
                head, tested = self.candidate(root, base, event)
                plan = self.plan(root, policy, base, head, tested, event)
                expected = self.plan(root, policy, base, head, tested, event)
                comparison = Comparison(event, str(plan["base_sha"]), str(plan["head_sha"]), tested)
                needs = self.outcomes(plan, policy)
                verify_gate(plan, needs, policy, comparison, expected_plan=expected)
                for missing in ("validation-plan", *policy.jobs):
                    broken = copy.deepcopy(needs)
                    del broken[missing]
                    with self.subTest(missing=missing), self.assertRaises(ContractError):
                        verify_gate(plan, broken, policy, comparison, expected_plan=expected)
                for mutation in (
                    "extra",
                    "failure",
                    "skip",
                    "cancelled",
                    "unknown",
                    "unselected-failure",
                ):
                    broken = copy.deepcopy(needs)
                    if mutation == "extra":
                        broken["unexpected-job"] = {"result": "success"}
                    elif mutation == "unselected-failure":
                        broken["rust"]["result"] = "failure"
                    else:
                        broken["documentation"]["result"] = {
                            "failure": "failure",
                            "skip": "skipped",
                            "cancelled": "cancelled",
                            "unknown": None,
                        }[mutation]
                    with self.subTest(mutation=mutation), self.assertRaises(ContractError):
                        verify_gate(plan, broken, policy, comparison, expected_plan=expected)
                for mutation in ("forged-skip", "stale-candidate"):
                    broken_plan = copy.deepcopy(plan)
                    if mutation == "forged-skip":
                        jobs = broken_plan["jobs"]
                        assert isinstance(jobs, dict)
                        jobs["documentation"] = False
                    else:
                        broken_plan["tested_sha"] = base
                    with self.subTest(mutation=mutation), self.assertRaises(ContractError):
                        verify_gate(broken_plan, needs, policy, comparison, expected_plan=expected)

    def test_main_manual_release_and_explicit_local_complete_remain_full(self) -> None:
        with self.repository() as (root, policy, base):
            path = root / "README.md"
            path.write_bytes(path.read_bytes() + b"\nMaintenance prose.\n")
            head = tested = self.commit(root)
            for event in ("push", "workflow_dispatch", "workflow_call", "local"):
                with self.subTest(event=event):
                    plan = self.plan(
                        root, policy, base, head, tested, event, complete=event == "local"
                    )
                    self.assertEqual(plan["profiles"], ["full"])
                    self.assertEqual(plan["jobs"], dict.fromkeys(policy.jobs, True))


class ApiPurposeContract(unittest.TestCase):
    """Caller purpose and proof contracts without compiler or network execution."""

    @staticmethod
    def step_script(workflow: str, name: str) -> str:
        step = workflow.split(f"      - name: {name}\n", 1)[1]
        body = step.split("        run: |\n", 1)[1]
        lines = []
        for line in body.splitlines():
            if line and not line.startswith("          "):
                break
            lines.append(line[10:] if line else "")
        return "\n".join(lines) + "\n"

    def test_local_wrapper_dispatch_and_failure_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "scripts"
            scripts.mkdir()
            shutil.copy2(ROOT / "scripts/check-public-api.sh", scripts)
            (scripts / "shared-ci.py").write_text(
                "import os, sys\n"
                "print('|'.join(sys.argv[1:]))\n"
                "raise SystemExit(int(os.environ.get('API_STUB_STATUS', '0')))\n"
            )
            for arguments, task in (
                ([], "api-development"),
                (["--development"], "api-development"),
                (["--published"], "api-published"),
            ):
                for status in (0, 17):
                    with self.subTest(arguments=arguments, status=status):
                        result = subprocess.run(
                            ["bash", str(scripts / "check-public-api.sh"), *arguments],
                            env={
                                **os.environ,
                                "API_STUB_STATUS": str(status),
                                "PODMAN_LENS_SEMVER_CHECK": "0",
                                "BOXFERRY_SEMVER_RELEASE_TYPE": "major",
                            },
                            text=True,
                            capture_output=True,
                            check=False,
                        )
                        self.assertEqual(result.returncode, status, result.stderr)
                        self.assertEqual(result.stdout.strip(), f"run|--task|{task}")
            for arguments in (
                ["--unknown"],
                ["--release-type-only"],
                ["--development", "extra"],
                ["--published", "--release-type", "major"],
            ):
                result = subprocess.run(
                    ["bash", str(scripts / "check-public-api.sh"), *arguments],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_policy_tasks_use_shared_selector_and_explicit_purpose(self) -> None:
        policy = json.loads((ROOT / "scripts/validation-policy.json").read_text())
        for purpose in ("development", "published"):
            command = policy["tasks"][f"api-{purpose}"]["commands"][0]
            self.assertEqual(command[:4], ["python", "-m", "boxferry_ci.api_baselines", "run"])
            self.assertEqual(command[command.index("--api-purpose") + 1], purpose)
            self.assertEqual(command[command.index("--event") + 1], "local")
            self.assertEqual(command[command.index("--package") + 1], "podman-lens")
            self.assertIn("--allow-initial", command)
            self.assertIn("--config", command)
            self.assertNotIn("--release-type", command)
        local = (ROOT / "scripts/check-all.sh").read_text()
        self.assertNotIn("PODMAN_LENS_SEMVER_CHECK", local)
        self.assertIn('run_step "Check initial public API contract" cargo test', local)
        self.assertIn('run_step "Check development public API compatibility"', local)

    def test_ci_distinguishes_development_and_exact_published_proof(self) -> None:
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        api = workflow_job(ci, "api")
        self.assertIn("api_purpose: ${{ inputs.api_purpose || 'development' }}", api)
        self.assertIn(
            "release_type: ${{ inputs.api_purpose != 'published' && "
            "needs.api-release-type.outputs.release_type || '' }}",
            api,
        )
        self.assertIn("default: published", ci.split("  push:", 1)[0])
        self.assertIn("value: ${{ jobs.pr-gate.outputs.published_api_candidate_sha }}", ci)
        gate = workflow_job(ci, "pr-gate")
        self.assertIn("needs.api.outputs.published_api_candidate_sha", gate)
        self.assertIn("published_api_candidate_sha: ${{ steps.binding.outputs.", gate)
        script = self.step_script(gate, "Expose successful candidate binding")
        candidate = "a" * 40
        for purpose, receipt, status in (
            ("development", "", 0),
            ("development", candidate, 0),
            ("published", candidate, 0),
            ("published", "", 1),
            ("published", "b" * 40, 1),
            ("published", "main", 1),
            ("unknown", candidate, 1),
        ):
            with self.subTest(purpose=purpose, receipt=receipt):
                with tempfile.TemporaryDirectory() as directory:
                    output = Path(directory) / "output"
                    result = subprocess.run(
                        ["bash", "-c", script],
                        env={
                            **os.environ,
                            "API_PURPOSE": purpose,
                            "PUBLISHED_API_CANDIDATE_SHA": receipt,
                            "GITHUB_SHA": candidate,
                            "GITHUB_OUTPUT": str(output),
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    exposed = output.read_text() if output.exists() else ""
                    if status:
                        self.assertEqual(exposed, "")
                    else:
                        self.assertIn(f"candidate_sha={candidate}\n", exposed)
                        self.assertEqual(
                            f"published_api_candidate_sha={candidate}\n" in exposed,
                            purpose == "published",
                        )

    def test_ci_intent_is_current_event_only_and_queue_stays_authoritative(self) -> None:
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        classifier = workflow_job(ci, "api-release-type")
        self.assertNotIn("--release-type-only", classifier)
        script = self.step_script(classifier, "Preserve pre-1.0 breaking-change intent")
        candidate, automation, base = "a" * 40, "b" * 40, "c" * 40
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output, calls = root / "output", root / "calls"
            for name, body in (
                (
                    "git",
                    'printf "git:%s\\n" "$*" >> "$CLASSIFIER_CALLS"\n'
                    'if [[ "$*" == "-C source log -1 --format=%s" ]]; then\n'
                    '  printf "%s\\n" "$CLASSIFIER_CURRENT_SUBJECT"\n'
                    'else printf "feat!: old trusted-main break\\n"; fi\n',
                ),
                (
                    "uv",
                    'printf "uv:%s\\n" "$*" >> "$CLASSIFIER_CALLS"\n'
                    'printf "release_type=major\\n" >> "$GITHUB_OUTPUT"\n'
                    'exit "${CLASSIFIER_QUEUE_STATUS:-0}"\n',
                ),
            ):
                executable = root / name
                executable.write_text("#!/bin/bash\nset -euo pipefail\n" + body)
                executable.chmod(0o755)
            cases = (
                (
                    "pull_request",
                    "fix: new unmarked change",
                    "feat!: old trusted-main break",
                    "",
                    0,
                ),
                ("pull_request", "feat!: current break", "fix: current subject", "major", 0),
                ("push", "feat!: unrelated title", "fix: current subject", "", 0),
                ("push", "", "fix!: current break", "major", 0),
                ("workflow_dispatch", "", "feat!: current break", "major", 0),
                ("pull_request", "fix: first line\nfeat!: injected second line", "", "", 0),
                ("merge_group", "fix: irrelevant", "", "major", 0),
                ("merge_group", "", "", "major", 17),
                ("unknown", "feat!: ignored", "", "", 1),
            )
            for event, title, subject, expected, status in cases:
                with self.subTest(event=event, title=title, subject=subject, status=status):
                    output.unlink(missing_ok=True)
                    calls.unlink(missing_ok=True)
                    result = subprocess.run(
                        ["bash", "-c", script],
                        env={
                            **os.environ,
                            "PATH": str(root) + os.pathsep + os.environ["PATH"],
                            "EVENT_NAME": event,
                            "SEMVER_CHANGE_SUBJECT": title,
                            "GITHUB_SHA": candidate,
                            "AUTOMATION_SHA": automation,
                            "QUEUE_BASE_SHA": base,
                            "DEFAULT_BRANCH": "main",
                            "GITHUB_OUTPUT": str(output),
                            "CLASSIFIER_CALLS": str(calls),
                            "CLASSIFIER_CURRENT_SUBJECT": subject,
                            "CLASSIFIER_QUEUE_STATUS": str(status),
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
                    if status == 0:
                        self.assertEqual(output.read_text(), f"release_type={expected}\n")
                    invoked = calls.read_text() if calls.exists() else ""
                    if event in {"push", "workflow_dispatch"}:
                        self.assertEqual(invoked, "git:-C source log -1 --format=%s\n")
                    elif event == "merge_group":
                        self.assertIn("boxferry_ci.release classify-queue", invoked)
                        self.assertIn(f"--candidate-sha {candidate}", invoked)
                        self.assertIn(f"--automation-sha {automation}", invoked)
                        self.assertIn(f"--queue-base-sha {base}", invoked)
                        self.assertIn("--default-branch main", invoked)
                        self.assertNotIn("git:", invoked)
                    else:
                        self.assertEqual(invoked, "")

    def test_release_has_one_standard_api_carrier_without_losing_other_receipts(self) -> None:
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        header = ci.split("  push:", 1)[0].split("    outputs:\n", 1)[1]
        self.assertEqual(
            set(re.findall(r"(?m)^      ([a-z_]+):$", header)),
            {"candidate_sha", "deterministic_published_api_candidate_sha"},
        )
        self.assertIn("value: ${{ jobs.pr-gate.outputs.published_api_candidate_sha }}", header)
        release = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertNotIn("needs.deterministic.outputs.published_api_candidate_sha", release)
        self.assertIn(
            "needs.deterministic.outputs.deterministic_published_api_candidate_sha", release
        )
        aggregate = workflow_job(release, "shared-release-gate")
        self.assertIn(
            "needs: [deterministic, release-metadata, native-conformance, semver, release-gate]",
            aggregate,
        )
        self.assertIn("needs_json: ${{ toJSON(needs) }}", aggregate)
        policy = json.loads((ROOT / ".github/release-policy.json").read_text())
        self.assertEqual(
            policy["required_jobs"],
            ["deterministic", "release-metadata", "native-conformance", "semver", "release-gate"],
        )
        candidate = "a" * 40
        needs: dict[str, Any] = {
            job: {"result": "success", "outputs": {"candidate_sha": candidate}}
            for job in policy["required_jobs"]
        }
        needs["deterministic"]["outputs"]["deterministic_published_api_candidate_sha"] = candidate
        needs["semver"]["outputs"]["published_api_candidate_sha"] = candidate
        self.assertEqual(shared_release.verify_gate(policy, needs, candidate), candidate)
        for job in policy["required_jobs"]:
            for mutation in ("failure", "wrong-candidate"):
                broken = copy.deepcopy(needs)
                if mutation == "failure":
                    broken[job]["result"] = "failure"
                else:
                    broken[job]["outputs"]["candidate_sha"] = "b" * 40
                with (
                    self.subTest(job=job, mutation=mutation),
                    self.assertRaises(shared_release.ReleaseError),
                ):
                    shared_release.verify_gate(policy, broken, candidate)
        for receipt in (None, "", "b" * 40, "main"):
            broken = copy.deepcopy(needs)
            if receipt is None:
                del broken["semver"]["outputs"]["published_api_candidate_sha"]
            else:
                broken["semver"]["outputs"]["published_api_candidate_sha"] = receipt
            with self.subTest(receipt=receipt), self.assertRaises(shared_release.ReleaseError):
                shared_release.verify_gate(policy, broken, candidate)
        duplicate = copy.deepcopy(needs)
        duplicate["deterministic"]["outputs"]["published_api_candidate_sha"] = candidate
        with self.assertRaises(shared_release.ReleaseError):
            shared_release.verify_gate(policy, duplicate, candidate)

    def test_release_requires_both_exact_published_receipts_before_binding(self) -> None:
        release = (ROOT / ".github/workflows/release.yml").read_text()
        for job in ("deterministic", "semver"):
            self.assertIn("api_purpose: published", workflow_job(release, job))
        semver = workflow_job(release, "semver")
        self.assertNotIn("release_type:", semver)
        self.assertIn("    needs: deterministic\n", semver)
        self.assertNotIn("api-release-type", release)
        self.assertNotIn("--release-type-only", release)
        gate = workflow_job(release, "release-gate")
        self.assertIn("needs: [deterministic, native-conformance, semver]", gate)
        for job, output in (
            ("deterministic", "deterministic_published_api_candidate_sha"),
            ("semver", "published_api_candidate_sha"),
        ):
            self.assertIn(f"needs.{job}.outputs.{output}", gate)
        self.assertNotIn("validation_only", gate)
        self.assertLess(
            gate.index("Require exact-candidate published API evidence"), gate.index("id: binding")
        )
        self.assertLess(
            gate.index("scripts/validate-native-evidence.sh"), gate.index("id: binding")
        )
        script = self.step_script(gate, "Require exact-candidate published API evidence")
        candidate = "a" * 40
        for first, second in (
            (candidate, candidate),
            ("", candidate),
            (candidate, ""),
            ("b" * 40, candidate),
            (candidate, "b" * 40),
            ("", ""),
            ("main", candidate),
        ):
            with self.subTest(deterministic=first, semver=second):
                result = subprocess.run(
                    ["bash", "-c", script],
                    env={
                        **os.environ,
                        "GITHUB_SHA": candidate,
                        "DETERMINISTIC_PUBLISHED_API_SHA": first,
                        "SEMVER_PUBLISHED_API_SHA": second,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0 if first == second == candidate else 1)


if __name__ == "__main__":
    subprocess.run([sys.executable, str(ROOT / "scripts/test-node-tools.py")], check=True)
    if sys.argv[1:] == ["--native"]:
        suite = unittest.TestSuite(
            [ConsumerContracts("check_shared_node_caller_has_no_independent_node_version_owner")]
        )
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        raise SystemExit(0 if result.wasSuccessful() else 1)
    unittest.main()
