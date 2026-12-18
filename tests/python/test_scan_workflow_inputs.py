"""Workflow inputs are data, never executable shell source."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"


@pytest.mark.parametrize("filename", ["epyon-scan.yml", "scan-public-repo.yml"])
def test_inputs_are_not_interpolated_into_shell(filename):
    workflow = yaml.safe_load((WORKFLOWS / filename).read_text())
    for job in workflow["jobs"].values():
        for step in job.get("steps", []):
            assert not re.search(r"\$\{\{\s*inputs\.", step.get("run", "")), step["name"]


def test_external_clone_treats_shell_syntax_as_url_data(tmp_path):
    workflow = yaml.safe_load((WORKFLOWS / "epyon-scan.yml").read_text())
    step = next(step for step in workflow["jobs"]["security-scan"]["steps"]
                if step["name"] == "Clone External Target Repository")
    marker = tmp_path / "injected"
    url = f'https://example.invalid/repo"; touch "{marker}"; #'
    script = 'git() { printf "%s\\n" "$@" > clone-args; mkdir -p target-repo; }\n'
    env = {"REPO_URL": url, "SUBDIR": "", "PR_NUMBER": "", "TARGET_REF": "", "SCAN_MODE": "quick"}
    result = subprocess.run(
        ["bash", "-eu", "-c", script + step["run"]],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert not marker.exists()
    assert url in (tmp_path / "clone-args").read_text()


def test_self_scan_uses_the_proposed_scanner_revision():
    workflow = yaml.safe_load((WORKFLOWS / "scan-private-repo.yml").read_text())
    job = workflow["jobs"]["security-scan-pr"]
    assert job["uses"] == "./.github/workflows/epyon-scan.yml"
    assert job["with"]["scanner_ref"] == "${{ github.sha }}"
    assert job["permissions"]["id-token"] == "write"


def test_image_builds_free_runner_disk_space_even_in_quick_mode():
    workflow = yaml.safe_load((WORKFLOWS / "epyon-scan.yml").read_text())
    cleanup = next(step for step in workflow["jobs"]["security-scan"]["steps"]
                   if step["name"] == "Free Disk Space")
    assert cleanup["if"] == "inputs.scan_mode != 'quick' || inputs.build_enabled"


@pytest.mark.parametrize(("threshold", "severity", "suppressed", "status", "message"), [
    ("", "high", False, 0, "Build Gate Passed"),
    ("1", None, False, 0, "Build Gate Passed"),
    ("1", "high", False, 1, "1 high severity findings detected"),
    ("1", "high", True, 0, "Build Gate Passed"),
    ("1", "critical", False, 1, "1 critical severity findings detected"),
    ("1.5", None, False, 1, "must be positive integers"),
])
def test_reusable_severity_thresholds(tmp_path, threshold, severity, suppressed, status, message):
    workflow = yaml.safe_load((WORKFLOWS / "epyon-scan.yml").read_text())
    inputs = workflow[True]["workflow_call"]["inputs"]
    job_env = workflow["jobs"]["security-scan"]["env"]
    for level in ("critical", "high"):
        assert inputs[f"{level}_threshold"]["type"] == "string"
        assert job_env[f"{level.upper()}_THRESHOLD"] == "${{ inputs." + level + "_threshold }}"

    finding = {"tool": "trivy", "vulnerability_id": "TEST-1",
               "package_name": "fixture-pkg", "package_version": "1.0"}
    summary = {f"{level}_findings": [finding] if level == severity else []
               for level in ("critical", "high", "medium", "low")}
    (tmp_path / "security-findings-summary.json").write_text(json.dumps(summary))
    if suppressed:
        (tmp_path / ".epyon-ignore.yml").write_text(
            "ignores:\n  - type: package\n    value: fixture-pkg@1.0\n"
            "    reason: Synthetic fixture\n    approved_by: test\n    expires: '2099-12-31'\n"
        )

    result = subprocess.run(
        [str(ROOT / "scripts/shell/check-severity-gate.sh")],
        cwd=tmp_path, capture_output=True, text=True,
        env={"PATH": os.environ["PATH"], "SCAN_DIR": str(tmp_path), "TARGET_DIR": str(tmp_path),
             "CRITICAL_THRESHOLD": threshold, "HIGH_THRESHOLD": threshold},
    )
    assert result.returncode == status, result.stdout + result.stderr
    assert message in result.stdout + result.stderr


@pytest.mark.parametrize(("fail_on_critical", "threshold", "status"), [
    ("false", "1", 0),
    ("true", "1", 1),
    ("true", "", 0),
])
def test_final_critical_check_honors_caller_policy(fail_on_critical, threshold, status):
    workflow = yaml.safe_load((WORKFLOWS / "epyon-scan.yml").read_text())
    step = next(step for step in workflow["jobs"]["security-scan"]["steps"]
                if step["name"] == "Fail on Critical Vulnerabilities")
    assert step["env"]["CRITICAL"] == "${{ steps.check-severity.outputs.critical }}"
    result = subprocess.run(
        ["bash", "-eu", "-c", step["run"]], capture_output=True, text=True,
        env={"CRITICAL": "1", "CRITICAL_THRESHOLD": threshold,
             "FAIL_ON_CRITICAL": fail_on_critical},
    )
    assert result.returncode == status, result.stdout + result.stderr


@pytest.mark.parametrize("filename", [
    ".github/workflows/scan-private-repo.yml",
    ".github/workflows/scan-public-repo.yml",
    ".github/workflows/security-scan-template.yml",
    "bin/templates/scan-private-repo.yml",
    "docs/integrations/scan-private-repo.yml",
])
def test_callers_forward_only_declared_secrets_and_oidc_permission(filename):
    reusable = yaml.safe_load((WORKFLOWS / "epyon-scan.yml").read_text())
    declared = reusable[True]["workflow_call"]["secrets"]
    workflow = yaml.safe_load((ROOT / filename).read_text())
    callers = [job for job in workflow["jobs"].values()
               if "epyon-scan.yml" in job.get("uses", "")]
    assert callers
    for job in callers:
        assert job["secrets"] == {
            name: "${{ secrets." + name + " }}" for name in declared
        }
        assert job["permissions"]["id-token"] == "write"
