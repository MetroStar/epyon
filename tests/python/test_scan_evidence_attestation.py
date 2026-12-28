"""Offline contract checks, not cryptographic-positive attestation evidence."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import zipfile

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/attest-scan-evidence.yml"
DEFINITION = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
STEPS = DEFINITION["jobs"]["attest"]["steps"]
NAME = "application_2026-12-22_16-01-01"
TARGET = {"repository": "https://github.com/example/application", "commit_sha": "a" * 40}


def code(name):
    return next(step["run"] for step in STEPS if step["name"] == name)


def source_files():
    return {
        "scan-manifest.json": json.dumps({"scan_metadata": {"scan_id": NAME}, "target": TARGET}).encode(),
        "scan-metadata.json": json.dumps({"scan_id": NAME, "target": TARGET}).encode(),
        "security-findings-summary.json": b'{"high_findings": []}',
        "security-findings-filtered.json": b'{"high_findings": []}',
        "trivy/status.json": b'{"tool": "trivy", "status": "completed"}',
        "provenance.json": b'{"unsigned": true}',
    }


def prepare(tmp_path, files=None, entries=None):
    files = source_files() if files is None else files
    directory = tmp_path / "input"
    directory.mkdir()
    archive_path = directory / "artifact.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        for name, value in files.items():
            archive.writestr(name, value)
        for info, value in entries or []:
            archive.writestr(info, value)
    return {
        **os.environ,
        "INPUT_DIR": str(directory),
        "OUTPUT_DIR": str(tmp_path / "output"),
        "ARTIFACT_NAME": NAME,
        "ARTIFACT_ID": "123",
        "ARCHIVE_SHA256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
        "GITHUB_REPOSITORY": "example/caller",
        "GITHUB_SHA": "b" * 40,
        "GITHUB_RUN_ID": "456",
        "GITHUB_RUN_ATTEMPT": "2",
        "GITHUB_OUTPUT": str(tmp_path / "step-output"),
    }


def execute(name, env):
    return subprocess.run([sys.executable, "-c", code(name)], env=env, capture_output=True, text=True, timeout=10)


def finalize(env):
    return execute("Finalize bounded evidence manifest", env)


def test_final_manifest_binds_exact_original_payloads_without_self_reference(tmp_path):
    original = source_files()
    original["consolidated-reports/scan-manifest.json"] = original["scan-manifest.json"]
    original["untrusted.py"] = b"raise RuntimeError('must never execute')"
    env = prepare(tmp_path, original)
    result = finalize(env)
    assert result.returncode == 0, result.stderr
    output = Path(env["OUTPUT_DIR"])
    manifest = json.loads((output / "scan-evidence-manifest.json").read_bytes())
    assert manifest["target"] == TARGET
    assert manifest["invocation"] == {
        "repository": "example/caller", "commit_sha": "b" * 40, "run_id": "456", "run_attempt": "2",
    }
    assert manifest["source_artifact"] == {"id": "123", "sha256": env["ARCHIVE_SHA256"]}
    assert set(manifest["file_hashes"]) == set(source_files())
    for name, raw in source_files().items():
        assert (output / name).read_bytes() == raw
        assert manifest["file_hashes"][name] == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert not (output / "untrusted.py").exists()
    assert not (output / "scan-evidence-attestation.jsonl").exists()
    assert "manifest_sha256=" in Path(env["GITHUB_OUTPUT"]).read_text()


@pytest.mark.parametrize("name", list(source_files())[:4])
def test_missing_required_members_refuse_before_output(tmp_path, name):
    files = source_files()
    del files[name]
    env = prepare(tmp_path, files)
    result = finalize(env)
    assert result.returncode != 0
    assert not Path(env["OUTPUT_DIR"]).exists()


@pytest.mark.parametrize("name", ["../outside.json", "/outside.json", r"trivy\status.json",
                                  "trivy/../status.json", "trivy//status.json"])
def test_unsafe_archive_members_refuse(tmp_path, name):
    env = prepare(tmp_path, entries=[(name, b"{}")])
    assert finalize(env).returncode != 0
    assert not Path(env["OUTPUT_DIR"]).exists()


@pytest.mark.parametrize("mode", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR])
def test_special_archive_members_refuse(tmp_path, mode):
    info = zipfile.ZipInfo("untrusted")
    info.external_attr = (mode | 0o777) << 16
    env = prepare(tmp_path, entries=[(info, b"outside")])
    assert finalize(env).returncode != 0


@pytest.mark.parametrize("raw", [
    b'{"x":1,"x":2}', b'{"x":{"y":1,"y":2}}', b'{"x":NaN}', b'{"x":1e999}', b"[]",
])
def test_invalid_or_lossy_json_refuses(tmp_path, raw):
    files = source_files()
    files["security-findings-summary.json"] = raw
    env = prepare(tmp_path, files)
    assert finalize(env).returncode != 0


@pytest.mark.parametrize("change", ["archive_hash", "scan_id", "metadata_id", "target_sha", "target_conflict", "mirror"])
def test_identity_and_digest_mismatches_refuse(tmp_path, change):
    files = source_files()
    if change == "scan_id":
        source = json.loads(files["scan-manifest.json"])
        source["scan_metadata"]["scan_id"] = "other"
        files["scan-manifest.json"] = json.dumps(source).encode()
    elif change == "metadata_id":
        files["scan-metadata.json"] = b'{"scan_id":"other"}'
    elif change == "target_sha":
        source = json.loads(files["scan-manifest.json"])
        source["target"]["commit_sha"] = None
        files["scan-manifest.json"] = json.dumps(source).encode()
    elif change == "target_conflict":
        files["scan-metadata.json"] = json.dumps({"scan_id": NAME, "target": {"commit_sha": "c" * 40}}).encode()
    elif change == "mirror":
        files["consolidated-reports/scan-manifest.json"] = b"{}"
    env = prepare(tmp_path, files)
    if change == "archive_hash":
        env["ARCHIVE_SHA256"] = "0" * 64
    assert finalize(env).returncode != 0
    assert not Path(env["OUTPUT_DIR"]).exists()


def test_duplicate_member_refuses(tmp_path):
    with pytest.warns(UserWarning, match="Duplicate name"):
        env = prepare(tmp_path, entries=[("scan-manifest.json", b"{}")])
    assert finalize(env).returncode != 0


def test_member_count_bound_refuses(tmp_path):
    env = prepare(tmp_path, entries=[(f"ignored/{index}.txt", b"x") for index in range(257)])
    assert finalize(env).returncode != 0


@pytest.mark.parametrize("change", ["size", "ratio", "root_symlink", "ambiguous_archive", "empty_archive"])
def test_archive_resource_bounds_and_input_selection_refuse(tmp_path, change):
    env = prepare(tmp_path)
    directory = Path(env["INPUT_DIR"])
    archive_path = directory / "artifact.zip"
    if change == "size":
        with archive_path.open("ab") as stream:
            stream.truncate(16_777_217)
    elif change == "ratio":
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, value in source_files().items():
                archive.writestr(name, value)
            archive.writestr("large.txt", b"a" * 100_000)
        env["ARCHIVE_SHA256"] = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    elif change == "root_symlink":
        actual = tmp_path / "outside.zip"
        archive_path.rename(actual)
        archive_path.symlink_to(actual)
    elif change == "ambiguous_archive":
        (directory / "other.zip").write_bytes(b"other")
    elif change == "empty_archive":
        with zipfile.ZipFile(archive_path, "w"):
            pass
        env["ARCHIVE_SHA256"] = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    assert finalize(env).returncode != 0
    assert not Path(env["OUTPUT_DIR"]).exists()


def inventory_fixture(tmp_path, inventory):
    tools = tmp_path / "tools"
    tools.mkdir()
    gh = tools / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json,sys\n"
        "assert sys.argv[1:] == ['api', '--hostname', 'github.com', "
        "'repos/example/caller/actions/runs/456/artifacts?per_page=100']\n"
        f"print({json.dumps(json.dumps(inventory))})\n"
    )
    gh.chmod(0o700)
    return {
        **os.environ,
        "PATH": str(tools),
        "ARTIFACT_NAME": NAME,
        "GITHUB_REPOSITORY": "example/caller",
        "GITHUB_RUN_ID": "456",
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_OUTPUT": str(tmp_path / "inventory-output"),
    }


def inventory():
    return {"total_count": 1, "artifacts": [{
        "id": 123, "name": NAME, "expired": False, "size_in_bytes": 1000,
        "digest": "sha256:" + "d" * 64, "workflow_run": {"id": 456},
    }]}


def test_same_run_inventory_selects_authenticated_id_and_digest(tmp_path):
    env = inventory_fixture(tmp_path, inventory())
    result = execute("Select bounded same-run artifact", env)
    assert result.returncode == 0, result.stderr
    assert Path(env["GITHUB_OUTPUT"]).read_text() == (
        "artifact_id=123\narchive_sha256=" + "d" * 64 + "\n"
    )


def test_inventory_accepts_exactly_one_selected_artifact_at_100_entry_bound(tmp_path):
    data = inventory()
    for index in range(99):
        item = dict(data["artifacts"][0], id=124 + index, name=f"other-{index}")
        data["artifacts"].append(item)
    data["total_count"] = 100
    env = inventory_fixture(tmp_path, data)
    result = execute("Select bounded same-run artifact", env)
    assert result.returncode == 0, result.stderr
    assert Path(env["GITHUB_OUTPUT"]).read_text().startswith("artifact_id=123\n")


@pytest.mark.parametrize("change", [
    "missing", "ambiguous", "incomplete", "too_many", "expired", "oversized",
    "invalid_digest", "wrong_run", "invalid_id",
])
def test_inventory_refuses_unavailable_or_inconsistent_source(tmp_path, change):
    data = inventory()
    item = data["artifacts"][0]
    if change == "missing":
        data = {"total_count": 0, "artifacts": []}
    elif change == "ambiguous":
        data["artifacts"].append(dict(item))
        data["total_count"] = 2
    elif change == "incomplete":
        data["total_count"] = 101
    elif change == "too_many":
        data["artifacts"].extend(dict(item, id=124 + index, name=f"other-{index}") for index in range(100))
        data["total_count"] = 101
    elif change == "expired":
        item["expired"] = True
    elif change == "oversized":
        item["size_in_bytes"] = 16_777_217
    elif change == "invalid_digest":
        item["digest"] = "md5:" + "d" * 32
    elif change == "wrong_run":
        item["workflow_run"]["id"] = 789
    elif change == "invalid_id":
        item["id"] = True
    env = inventory_fixture(tmp_path, data)
    assert execute("Select bounded same-run artifact", env).returncode != 0
    assert not Path(env["GITHUB_OUTPUT"]).exists()


@pytest.mark.parametrize(("field", "value"), [
    ("ARTIFACT_NAME", "../other"), ("ARTIFACT_NAME", "x\narchive_sha256=fake"),
    ("GITHUB_RUN_ID", "456/../789"), ("GITHUB_REPOSITORY", "../other"),
    ("GITHUB_API_URL", "https://unapproved.invalid"),
])
def test_inventory_rejects_bad_inputs_before_api_call(tmp_path, field, value):
    env = inventory_fixture(tmp_path, inventory())
    env[field] = value
    assert execute("Select bounded same-run artifact", env).returncode != 0
    assert not Path(env["GITHUB_OUTPUT"]).exists()


@pytest.mark.parametrize("change", [
    "manifest", "report", "extra", "missing_report", "manifest_symlink", "report_symlink",
    "dangling_symlink", "root_symlink", "bundle_symlink",
    "missing_bundle", "empty_bundle", "oversized_bundle",
])
def test_freeze_refuses_payload_mutations_and_unavailable_bundles(tmp_path, change):
    env = prepare(tmp_path)
    assert finalize(env).returncode == 0
    output = Path(env["OUTPUT_DIR"])
    manifest = output / "scan-evidence-manifest.json"
    env["MANIFEST_SHA256"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
    bundle = tmp_path / "bundle.json"
    env["ATTESTATION_BUNDLE"] = str(bundle)
    if change != "missing_bundle":
        bundle.write_bytes(b"" if change == "empty_bundle" else b"x")
    if change == "oversized_bundle":
        bundle.write_bytes(b"x" * 2_097_153)
    if change == "manifest":
        manifest.write_bytes(manifest.read_bytes() + b" ")
    if change == "report":
        (output / "security-findings-summary.json").write_bytes(b"{}")
    if change == "extra":
        (output / "extra.json").write_bytes(b"{}")
    if change == "missing_report":
        (output / "security-findings-summary.json").unlink()
    if change in ("manifest_symlink", "report_symlink"):
        path = manifest if change == "manifest_symlink" else output / "security-findings-summary.json"
        original = tmp_path / "original-payload"
        path.rename(original)
        path.symlink_to(original)
    if change == "dangling_symlink":
        (output / "extra.json").symlink_to(tmp_path / "absent")
    if change == "root_symlink":
        original = tmp_path / "original-output"
        output.rename(original)
        output.symlink_to(original, target_is_directory=True)
    if change == "bundle_symlink":
        original = tmp_path / "original-bundle"
        bundle.rename(original)
        bundle.symlink_to(original)
    result = execute("Freeze payload and retain bundle", env)
    assert result.returncode != 0
    assert not (output / "scan-evidence-attestation.jsonl").exists()


def test_bundle_packaging_is_not_signature_verification(tmp_path):
    env = prepare(tmp_path)
    assert finalize(env).returncode == 0
    output = Path(env["OUTPUT_DIR"])
    env["MANIFEST_SHA256"] = hashlib.sha256((output / "scan-evidence-manifest.json").read_bytes()).hexdigest()
    bundle = tmp_path / "action-output"
    bundle.write_bytes(b"synthetic opaque bytes; not an authentic signature")
    env["ATTESTATION_BUNDLE"] = str(bundle)
    result = execute("Freeze payload and retain bundle", env)
    assert result.returncode == 0, result.stderr
    assert (output / "scan-evidence-attestation.jsonl").read_bytes() == bundle.read_bytes()


def test_workflow_never_checks_out_or_executes_scan_artifact_code():
    assert set(DEFINITION["on"]) == {"workflow_call"}
    assert set(DEFINITION["on"]["workflow_call"]["inputs"]) == {"artifact_name"}
    job = DEFINITION["jobs"]["attest"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job["permissions"] == {
        "contents": "read", "actions": "read", "id-token": "write", "attestations": "write",
    }
    assert not any("checkout@" in step.get("uses", "") for step in STEPS)
    assert all("${{ inputs." not in step.get("run", "") for step in STEPS)
    assert all("if" not in step and "continue-on-error" not in step for step in STEPS)
    assert not any("secrets" in str(step) for step in STEPS)
    assert [step["uses"] for step in STEPS if "uses" in step] == [
        "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
        "actions/upload-artifact@330a01c490aca151604b8cf639adc76d48f6c5d4",
    ]
    download = STEPS[1]
    assert download["with"]["skip-decompress"] == "true"
    assert download["with"]["digest-mismatch"] == "error"
    assert download["with"]["artifact-ids"] == "${{ steps.source.outputs.artifact_id }}"
    assert not {"repository", "run-id", "github-token"} & download["with"].keys()
    attest = next(step for step in STEPS if step.get("id") == "attest")
    assert attest["uses"] == "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
    assert attest["with"]["subject-path"].endswith("/scan-evidence-manifest.json")
    assert STEPS[-1]["with"]["name"] == "attested-${{ inputs.artifact_name }}"
