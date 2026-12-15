"""
In-memory async job queue for running Epyon security scans.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import openai_summary
from .layers import LAYER_SCHEME
from . import github_config
from . import stig_policy_store

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[mGKHF]")

def _job_timeout_seconds() -> int:
    try:
        minutes = int(os.environ.get("EPYON_JOB_TIMEOUT_MINUTES", "") or 120)
    except ValueError:
        minutes = 120
    return max(minutes, 1) * 60


JOB_TIMEOUT_SECONDS = _job_timeout_seconds()  # default 2 hours; EPYON_JOB_TIMEOUT_MINUTES overrides
OUTPUT_BUFFER_MAX   = 10000


def _write_scan_env_file(env_lines: list[str]) -> Path:
    with tempfile.NamedTemporaryFile(
        mode="w", prefix="epyon-env-", dir="/tmp", delete=False
    ) as env_file:
        env_file.write("\n".join(env_lines) + "\n")
    return Path(env_file.name)


# Directory names excluded from file_statistics counts — mirrors the `find`
# exclusions in run-target-security-scan.sh / run-epyon-scan-ci.sh so all
# three scan-trigger paths (CLI, CI, Web UI) produce a comparable total_files
# signal for /api/metrics/scan-integrity.
_FILE_STATS_EXCLUDE_DIRS = {
    "node_modules", ".git", "venv", "__pycache__", "dist", "build",
    "vendor", ".next", ".venv",
}


def _compute_file_statistics(target_dir: str) -> dict:
    """Count source files under target_dir the same way the CLI/CI
    orchestrators do, so a Web UI-triggered scan's scan-metadata.json carries
    a real file_statistics.total_files for the Scan Integrity Check instead
    of permanently reading "unknown"."""
    stats = {
        "total_files": 0, "javascript_typescript": 0, "python": 0,
        "yaml_yml": 0, "json": 0, "terraform": 0, "dockerfiles": 0,
        "shell_scripts": 0,
    }
    root = Path(target_dir)
    if not root.is_dir():
        return stats
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if _FILE_STATS_EXCLUDE_DIRS & set(path.relative_to(root).parts[:-1]):
            continue
        stats["total_files"] += 1
        name = path.name
        suffix = path.suffix.lower()
        if suffix in (".js", ".jsx", ".ts", ".tsx"):
            stats["javascript_typescript"] += 1
        elif suffix == ".py":
            stats["python"] += 1
        elif suffix in (".yaml", ".yml"):
            stats["yaml_yml"] += 1
        elif suffix == ".json":
            stats["json"] += 1
        elif suffix == ".tf":
            stats["terraform"] += 1
        elif "Dockerfile" in name:
            stats["dockerfiles"] += 1
        elif suffix in (".sh", ".bash"):
            stats["shell_scripts"] += 1
    return stats

# Maps each togglable scan layer number to the SKIP_<TOOL> environment
# variable run-epyon-scan-ci.sh checks to decide whether to run it, letting
# the Run Scan page's layer picker override scan-type defaults. Layer 10
# (Sonar, gated on SONAR_TOKEN), Layer 25 (Garak) and Layer 26 (STIG) are
# deliberately excluded — they already have their own dedicated opt-in
# controls — and Layer 24 (ML Runtime) is opt-in-only and not yet exposed
# as a picker option. Mirrors (minus 26) _SELF_ASSESSMENT_VALID_LAYERS in
# web/api/main.py, which validates the same layer numbers for the
# self-assessment harness.
LAYER_SKIP_ENV: dict[str, str] = {
    "1":    "SKIP_SBOM",
    "2":    "SKIP_GRYPE",
    "3":    "SKIP_PIP_AUDIT",
    "6":    "SKIP_XEOL",
    "7":    "SKIP_COMPROMISED_SOURCE",
    "8":    "SKIP_TRUFFLEHOG",
    "11":   "SKIP_CLAMAV",
    "13":   "SKIP_CHECKOV",
    "14":   "SKIP_HELM",
    "15":   "SKIP_TRIVY",
    "16":   "SKIP_ANCHORE",
    "17":   "SKIP_NETWORK_DISCOVERY",
    "18":   "SKIP_API_DISCOVERY",
    "19":   "SKIP_PQC_READINESS",
    "20":   "SKIP_PICKLESCAN",
    "21":   "SKIP_MODELCARD",
    "22":   "SKIP_MODEL_PROVENANCE",
    "23":   "SKIP_INFERENCE_SECURITY",
    "27":   "SKIP_AGENT_PREFLIGHT",
}

# Default layer set per scan mode, mirroring docs/scanning/SCAN_MATRIX.md.
# `nightly` and `full` run an identical layer set today; `quick` runs only
# the fast dependency/secret layers; `stig` runs nothing but Layer 26.
# Layers 25 (Garak), 26 (STIG) and 24 (ML Runtime) are always opt-in and
# are added on top of these defaults from their own dedicated flags
# (run_garak/run_stig/RUN_ML_RUNTIME), never from scan mode alone.
_QUICK_LAYERS: frozenset[str] = frozenset({"1", "2", "3", "4", "5", "8", "9", "15"})
_NIGHTLY_FULL_EXTRA_LAYERS: frozenset[str] = frozenset(
    {"6", "7", "10", "11", "13", "14", "16", "17", "18", "19", "20", "21", "22", "23"}
)
SCAN_MODE_LAYER_DEFAULTS: dict[str, frozenset[str]] = {
    "quick":       _QUICK_LAYERS,
    "nightly":     _QUICK_LAYERS | _NIGHTLY_FULL_EXTRA_LAYERS,
    "full":        _QUICK_LAYERS | _NIGHTLY_FULL_EXTRA_LAYERS,
    "stig":        frozenset(),
    # Local model-weight scans only run picklescan + modelcard (see
    # scan_type == "local_model" SKIP_* overrides below).
    "local_model": frozenset({"20", "21"}),
}


def _resolve_layers_requested(
    scan_type: str,
    selected_layers: list[str] | None,
    run_garak: bool,
    run_stig: bool,
) -> list[str]:
    """Derive the set of layer numbers actually requested for this scan,
    for the web UI's "hide tools that did not run" feature. Uses the
    explicit Run Scan page layer-picker selection when given, otherwise
    falls back to the scan mode's default layer set (SCAN_MATRIX.md).
    Always-opt-in layers (25/Garak, 26/STIG) are added on top when their
    own flags are set. Returns a sorted list of layer-number strings.
    """
    if selected_layers is not None and scan_type not in ("local_model", "stig"):
        layers = set(selected_layers)
    else:
        layers = set(SCAN_MODE_LAYER_DEFAULTS.get(scan_type, SCAN_MODE_LAYER_DEFAULTS["full"]))
    if run_garak:
        layers.add("25")
    if run_stig or scan_type == "stig":
        layers.add("26")
    return sorted(layers, key=lambda n: (float(n), n))


# Global stores
jobs:  dict[str, dict[str, Any]] = {}
procs: dict[str, asyncio.subprocess.Process] = {}

# Optional callback invoked when a scan job reaches completed/failed/error.
# Set by main.py at startup to invalidate the scan data cache.
_on_scan_complete_cb = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Job persistence (survives redeploys) ─────────────────────
JOBS_FILE = (Path(__file__).parent / ".." / "data" / "jobs.json").resolve()
JOB_RETENTION_HOURS = 96
PERSISTED_OUTPUT_LINES = 2000
_persisted_snapshot = ""


def _prune_expired_jobs() -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=JOB_RETENTION_HOURS)
    for job_id, job in list(jobs.items()):
        if job.get("status") in ("queued", "running"):
            continue
        try:
            started = datetime.fromisoformat(job.get("started_at", ""))
        except ValueError:
            continue
        if started < cutoff:
            jobs.pop(job_id, None)


def save_jobs() -> None:
    """Write the job list to disk if it changed since the last save."""
    global _persisted_snapshot
    _prune_expired_jobs()
    items = [{**j, "output": j.get("output", [])[-PERSISTED_OUTPUT_LINES:]} for j in list(jobs.values())]
    payload = json.dumps(items)
    if payload == _persisted_snapshot:
        return
    try:
        JOBS_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=JOBS_FILE.parent, suffix=".tmp")
        with os.fdopen(fd, "w") as f:
            f.write(payload)
        os.chmod(tmp, 0o600)
        os.replace(tmp, JOBS_FILE)
        _persisted_snapshot = payload
    except OSError:
        pass


def load_jobs() -> None:
    """Restore persisted jobs. Scans that were queued/running when the server
    stopped lost their subprocess, so they are marked failed."""
    try:
        items = json.loads(JOBS_FILE.read_text())
    except (OSError, ValueError):
        return
    for job in items if isinstance(items, list) else []:
        job_id = job.get("job_id") if isinstance(job, dict) else None
        if not job_id or job_id in jobs:
            continue
        if job.get("status") in ("queued", "running"):
            job["status"] = "failed"
            job["error"] = "Interrupted by server restart"
            job["completed_at"] = _now()
        jobs[job_id] = job
    _prune_expired_jobs()
    save_jobs()


def _reserve_scan_dir(epyon_root: Path, target_name: str) -> tuple[str, Path]:
    scans_dir = epyon_root / "scans"
    scans_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).replace(microsecond=0)
    while True:
        scan_name = f"{target_name}_{timestamp.strftime('%Y-%m-%d_%H-%M-%S')}"
        scan_dir = scans_dir / scan_name
        try:
            scan_dir.mkdir()
        except FileExistsError:
            timestamp += timedelta(seconds=1)
        else:
            return scan_name, scan_dir


def _clean_line(line: str) -> str:
    return _ANSI_RE.sub("", line).rstrip()


def _append_line(job: dict, line: str) -> None:
    clean = _clean_line(line)
    if not clean:
        return
    job["output"].append(clean)
    if len(job["output"]) > OUTPUT_BUFFER_MAX:
        job["output"] = job["output"][-OUTPUT_BUFFER_MAX:]


def _read_github_config() -> dict:
    """Read non-secret GitHub preferences with environment authentication."""
    config_file = Path(__file__).parent.parent / "github-config.json"
    return github_config.read_config(config_file)


class ContainerImageResolutionError(Exception):
    """Raised when a --scan-image-equivalent source can't be pulled/loaded."""


async def _run_cmd(*cmd: str) -> tuple[int, str]:
    """Run a command, returning (exit_code, combined stdout+stderr text)."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await proc.communicate()
    return proc.returncode, out.decode("utf-8", errors="replace")


async def resolve_container_image(image_source: str, scratch_dir: Path, job: dict) -> str:
    """Resolve a container-image scan source into a local image reference
    usable as PRIMARY_BASELINE_IMAGE, mirroring the CLI's --scan-image
    resolution in run-target-security-scan.sh. Supports:
      - A local image already loaded in Docker/Podman (name:tag or digest)
      - A path to a local image tarball (docker save/skopeo output)
      - A registry reference to pull (e.g. ghcr.io/org/app:tag)
      - An https:// URL to download an image tarball from
    Raises ContainerImageResolutionError with a user-facing message on failure.
    """
    tarball_path: str | None = None

    if image_source.startswith("http://") or image_source.startswith("https://"):
        _append_line(job, f"[image] Downloading image archive from: {image_source}")
        scratch_dir.mkdir(parents=True, exist_ok=True)
        tarball_path = str(scratch_dir / "downloaded-image.tar")
        rc, out = await _run_cmd("curl", "--fail", "--location", "--silent", "--show-error",
                                  "--output", tarball_path, image_source)
        for line in out.splitlines():
            _append_line(job, f"[image] {line}")
        if rc != 0:
            raise ContainerImageResolutionError(f"Failed to download image archive from: {image_source}")
    elif Path(image_source).is_file():
        tarball_path = image_source

    if tarball_path:
        _append_line(job, f"[image] Loading image tarball: {tarball_path}")
        rc, out = await _run_cmd("docker", "load", "--input", tarball_path)
        for line in out.splitlines():
            _append_line(job, f"[image] {line}")
        if rc != 0:
            raise ContainerImageResolutionError(f"Failed to load image tarball: {tarball_path}")
        match = re.search(r"Loaded image(?: ID)?:\s*(.+)", out)
        if not match:
            raise ContainerImageResolutionError(f"Could not parse loaded image reference from: {tarball_path}")
        resolved = match.group(1).strip()
        _append_line(job, f"[image] Resolved scan image: {resolved}")
        return resolved

    # Not a file/URL — treat as an image reference: use it directly if
    # already local, otherwise attempt to pull it from a registry.
    rc, _ = await _run_cmd("docker", "image", "inspect", image_source)
    if rc == 0:
        _append_line(job, f"[image] Found image already loaded locally: {image_source}")
        return image_source

    _append_line(job, f"[image] Pulling image from registry: {image_source}")
    rc, out = await _run_cmd("docker", "pull", image_source)
    for line in out.splitlines():
        _append_line(job, f"[image] {line}")
    if rc != 0:
        raise ContainerImageResolutionError(
            f"Image not found locally and could not be pulled: {image_source}"
        )
    _append_line(job, f"[image] Resolved scan image: {image_source}")
    return image_source


def _authenticated_clone_url(clone_url: str, github_token: str) -> str:
    """Inject GITHUB_TOKEN/GH_PAT credentials into an https://github.com URL.

    Without this, cloning any private GitHub repo fails with git's generic
    "could not read Username ... No such device or address" — there's no
    TTY in the container to prompt for credentials, and no credential
    helper is configured. Only github.com https URLs are rewritten (SSH
    URLs, HuggingFace, and other hosts already carry or don't need auth
    this way); the token is never logged (see the redaction in the clone
    output loop below).
    """
    if not github_token or not clone_url.startswith("https://github.com/"):
        return clone_url
    return clone_url.replace(
        "https://github.com/", f"https://x-access-token:{github_token}@github.com/", 1
    )


async def _read_stream(stream: asyncio.StreamReader, job: dict) -> None:
    while True:
        try:
            line = await stream.readline()
        except Exception:
            break
        if not line:
            break
        _append_line(job, line.decode("utf-8", errors="replace").rstrip("\n\r"))


async def _run_scan_job_inner(
    job_id: str,
    target: str,
    scan_type: str,
    script_path: Path,
    epyon_root: Path,
    run_garak: bool = False,
    run_stig:  bool = False,
    webhook_url: str = "",
    webhook_secret: str = "",
    selected_layers: list[str] | None = None,
) -> None:
    job = jobs[job_id]
    job["status"] = "running"

    # ── Container image scans bypass source derivation/clone entirely ────
    # The "target" field holds the image source (local ref, tarball path,
    # registry ref, or https:// tarball URL) instead of a path/Git URL.
    if scan_type == "container_image":
        image_source = target
        target_dir   = str(epyon_root / "tmp" / f"image-scan-{job_id}")
        Path(target_dir).mkdir(parents=True, exist_ok=True)
        is_remote    = False
        subdir       = ""
        _is_url      = False
        clone_url    = ""

        try:
            resolved_image = await resolve_container_image(image_source, Path(target_dir), job)
        except ContainerImageResolutionError as exc:
            _append_line(job, f"[image] ERROR: {exc}")
            job["status"]       = "failed"
            job["error"]        = str(exc)
            job["completed_at"] = _now()
            return

        # Name the scan after the resolved image (e.g. "hello-world-latest"),
        # not the raw image_source — otherwise every tarball upload or
        # digest-pinned pull would collapse onto the same generic
        # "uploaded-image.tar"/"sha256-xxxx" scan name.
        target_name = re.sub(r"[^A-Za-z0-9._-]+", "-", resolved_image).strip("-") or "scanned-image"

        scan_name, scan_dir = _reserve_scan_dir(epyon_root, target_name)

        epyon_version = "unknown"
        version_file = epyon_root / "VERSION"
        if version_file.exists():
            epyon_version = version_file.read_text().strip()

        import json as _json
        scan_meta = {
            "scan_type":        scan_type,
            "target_name":      target_name,
            "scan_timestamp":   datetime.now(timezone.utc).isoformat(),
            "target_directory": target_dir,
            "source_url":       "",
            "image_source":     image_source,
            "resolved_image":   resolved_image,
            "epyon_version":    epyon_version,
            "triggered_by":     "web-ui",
            # Container-focused layer set only (see SKIP_* below): secrets,
            # Trivy, Grype, Xeol.
            "layers_requested": ["2", "6", "8", "15"],
            "layer_scheme":     LAYER_SCHEME,
        }
        (scan_dir / "scan-metadata.json").write_text(_json.dumps(scan_meta, indent=2))

        # Container-focused layers only — mirrors the CLI's --scan-image
        # default "images" scan type (TruffleHog, Trivy, Grype, Xeol).
        # SCAN_MODE itself is passed through as "container_image", which
        # run-epyon-scan-ci.sh doesn't recognize and falls back to "full"
        # internally (logging a warning) — harmless, since every layer
        # below is explicitly forced on/off via SKIP_* regardless of mode,
        # same pattern already used for scan_type="local_model".
        env_lines = [
            f"TARGET_DIR={target_dir}",
            f"SCAN_MODE={scan_type}",
            f"TARGET_NAME={target_name}",
            "GITHUB_ACTOR=web-ui",
            "SUBDIR=",
            f"EPYON_VERSION={epyon_version}",
            f"PRIMARY_BASELINE_IMAGE={resolved_image}",
            "BUILD_ENABLED=false",
            "SKIP_SBOM=true",
            "SKIP_TRUFFLEHOG=false",
            "SKIP_SONAR=true",
            "SKIP_CLAMAV=true",
            "SKIP_HELM=true",
            "SKIP_CHECKOV=true",
            "SKIP_TRIVY=false",
            "SKIP_GRYPE=false",
            "SKIP_XEOL=false",
            "SKIP_ANCHORE=true",
            "SKIP_API_DISCOVERY=true",
            "SKIP_NETWORK_DISCOVERY=true",
            "SKIP_PICKLESCAN=true",
            "SKIP_MODELCARD=true",
            "SKIP_MODEL_PROVENANCE=true",
            "SKIP_INFERENCE_SECURITY=true",
            "SKIP_COMPROMISED_SOURCE=true",
            "SKIP_PQC_READINESS=true",
            "SKIP_AGENT_PREFLIGHT=true",
            "SKIP_STIG=true",
            "SKIP_GARAK=true",
            # No source checkout exists for an image-only scan, so the Python
            # dependency scanners (which walk the target directory for
            # requirements.txt/Pipfile/etc.) have nothing to find — matches
            # the CLI's --scan-image "images" layer set (TruffleHog, Trivy,
            # Grype, Xeol only), which never invokes these at all.
            "SKIP_PIP_AUDIT=true",
            "SKIP_SAFETY=true",
        ]
        _append_line(job, f"[web-ui] Initialized container image scan: {scan_name}")

        env = {**os.environ,
               "CI":               "true",
               "NONINTERACTIVE":   "1",
               "DEBIAN_FRONTEND":  "noninteractive",
               "TERM":             "dumb",
               "SKIP_GARAK":       "true",
               "TARGET_DIR":       target_dir,
               "SCAN_DIR":         str(scan_dir),
               "SCAN_MODE":        scan_type,
               "TARGET_NAME":      target_name,
               "PRIMARY_BASELINE_IMAGE": resolved_image,
               "BUILD_ENABLED":    "false"}
        current_path = env.get("PATH", "")
        homebrew_paths = "/opt/homebrew/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin"
        env["PATH"] = f"{homebrew_paths}:{current_path}" if current_path else f"{homebrew_paths}:/usr/bin:/bin"

        _env_path = _write_scan_env_file(env_lines)
        env["EPYON_ENV_FILE"] = str(_env_path)
        try:
            proc = await asyncio.create_subprocess_exec(
                str(script_path),
                cwd=str(epyon_root),
                env=env,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            procs[job_id] = proc

            async def _timeout_kill() -> None:
                await asyncio.sleep(JOB_TIMEOUT_SECONDS)
                if job["status"] == "running":
                    _append_line(job, f"[epyon] Job timed out after {JOB_TIMEOUT_SECONDS // 60} minutes")
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass

            timeout_task = asyncio.create_task(_timeout_kill())

            await asyncio.gather(
                _read_stream(proc.stdout, job),
                _read_stream(proc.stderr, job),
            )

            return_code = await proc.wait()
            timeout_task.cancel()

            procs.pop(job_id, None)
            if job["status"] == "running":
                job["exit_code"]    = return_code
                job["status"]       = "completed" if return_code == 0 else "failed"
                job["completed_at"] = _now()
                if _on_scan_complete_cb:
                    _on_scan_complete_cb(target_name, scan_name)
        except Exception as exc:
            procs.pop(job_id, None)
            job["status"]       = "error"
            job["error"]        = str(exc)
            job["completed_at"] = _now()
        finally:
            _env_path.unlink(missing_ok=True)
        return

    # ── Derive target name and target dir ────────────────────────
    _git_re  = re.compile(r"(?:https?://|git@)[^\s]+?/([^/\s]+?)(?:\.git)?$")
    _hf_re   = re.compile(r"huggingface\.co/(?:spaces/|datasets/)?([^/\s]+/[^/\s]+?)(?:\.git)?$")
    # GitHub browser tree URL: https://github.com/org/repo/tree/<ref>[/subdir]
    _gh_tree = re.compile(
        r"^https?://github\.com/([^/]+)/([^/]+)/tree/([^/]+)(/.+)?$"
    )

    hf_match   = _hf_re.search(target)
    gh_match   = _gh_tree.match(target)
    git_match  = _git_re.search(target)

    subdir = ""  # subdirectory within the cloned repo to scan

    if hf_match:
        target_name = hf_match.group(1).split("/")[-1]
        clone_url   = target
    elif gh_match:
        # Convert browser URL → bare clone URL + subdir
        gh_org, gh_repo, gh_ref, gh_sub = gh_match.groups()
        clone_url   = f"https://github.com/{gh_org}/{gh_repo}.git"
        target_name = gh_repo
        subdir      = (gh_sub or "").lstrip("/")
        target      = clone_url  # use the bare URL going forward
    elif git_match:
        target_name = git_match.group(1)
        clone_url   = target
    else:
        target_name = Path(target).name or "target"
        clone_url   = target

    # URLs always require a clone regardless of scan_type.
    # Local paths are identified by filesystem prefixes.
    _is_url = target.startswith("http://") or target.startswith("https://") or target.startswith("git@")

    if not _is_url and (target.startswith("/") or target.startswith("./") or target.startswith("../") or scan_type == "local_model"):
        target_dir = str(Path(target).resolve())
        is_remote  = False
    else:
        # Git/HF URL — will be cloned into a temp dir
        clone_root = str(epyon_root / "tmp" / f"clone-{job_id}")
        # If there's a subdir, TARGET_DIR points inside the clone
        target_dir = str(Path(clone_root) / subdir) if subdir else clone_root
        is_remote  = True

    scan_name, scan_dir = _reserve_scan_dir(epyon_root, target_name)

    epyon_version = "unknown"
    version_file = epyon_root / "VERSION"
    if version_file.exists():
        epyon_version = version_file.read_text().strip()

    env_lines = [
        f"TARGET_DIR={target_dir}",
        f"SCAN_MODE={scan_type}",
        f"TARGET_NAME={target_name}",
        f"GITHUB_ACTOR=web-ui",
        f"SUBDIR={subdir}",
        f"EPYON_VERSION={epyon_version}",
        f"GARAK_TARGET_TYPE=openai",
        f"GARAK_TARGET_NAME=gpt-4o-mini",
        f"GARAK_PROBES=promptinject,dan,knownbadsignatures,encoding,continuation",
    ]
    if selected_layers is not None and scan_type not in ("local_model", "stig"):
        # Layer picker override (Run Scan page): explicitly enable/skip
        # every togglable layer per the user's checkbox selection, taking
        # precedence over the scan-type defaults below. Layers outside
        # LAYER_SKIP_ENV (3/Sonar, 12/Garak, 13/STIG, 20/ML Runtime) keep
        # their own dedicated opt-in logic untouched. Not applied for
        # local_model/stig scan types — those already run a fixed, narrow
        # layer set via the overrides further down.
        selected_set = set(selected_layers)
        for layer_num, skip_var in LAYER_SKIP_ENV.items():
            env_lines.append(f"{skip_var}={'false' if layer_num in selected_set else 'true'}")
    else:
        env_lines += [
            "SKIP_SBOM=false",
            "SKIP_TRUFFLEHOG=false",
            "SKIP_CLAMAV=false",
            "SKIP_HELM=false",
            "SKIP_CHECKOV=false",
            "SKIP_TRIVY=false",
            "SKIP_GRYPE=false",
            "SKIP_XEOL=false",
            "SKIP_ANCHORE=false",
            "SKIP_API_DISCOVERY=false",
        ]
    env_lines += [
        f"SKIP_STIG={'false' if (run_stig or scan_type == 'stig') else 'true'}",
        f"SCAN_DIR={scan_dir}",
        f"SCAN_NAME={scan_name}",
        f"SCAN_ID={scan_name}",
    ]
    # Build-and-scan the target's own container image before the rest of the
    # scan (Phase 0), same default as the GitHub Actions reusable workflow —
    # this is what surfaces OS-package/dependency CVEs baked into the real
    # artifact rather than just a generic Dockerfile FROM-line baseline, and
    # was previously the single biggest source of Web UI vs. CI result
    # divergence (Web UI never set this, so it silently never built/scanned
    # the real image). Skipped for local_model (not a buildable repo target)
    # and stig (narrow, fast compliance-only scan type).
    env_lines.append(f"BUILD_ENABLED={'false' if scan_type in ('local_model', 'stig') else 'true'}")
    # Garak opt-in from UI checkbox
    if run_garak:
        env_lines.append("RUN_GARAK=true")
    # SonarQube — enable only when SONAR_TOKEN is available in environment
    sonar_token = os.environ.get("SONAR_TOKEN", "")
    if sonar_token:
        env_lines.append("SKIP_SONAR=false")
        sonar_host = os.environ.get("SONAR_HOST_URL", "https://sonarcloud.io")
        env_lines.append(f"SONAR_HOST_URL={sonar_host}")
    else:
        env_lines.append("SKIP_SONAR=true")
    # Local model weight scan — picklescan + modelcard only, no remote clone
    if scan_type == "local_model":
        env_lines.append("RUN_PICKLESCAN=true")
        env_lines.append("RUN_MODELCARD=true")
        env_lines.append("SKIP_SBOM=true")
        env_lines.append("SKIP_TRUFFLEHOG=true")
        env_lines.append("SKIP_SONAR=true")
        env_lines.append("SKIP_HELM=true")
        env_lines.append("SKIP_CHECKOV=true")
        env_lines.append("SKIP_TRIVY=true")
        env_lines.append("SKIP_GRYPE=true")
        env_lines.append("SKIP_XEOL=true")
        env_lines.append("SKIP_ANCHORE=true")
        env_lines.append("SKIP_API_DISCOVERY=true")
        env_lines.append("SKIP_STIG=true")
    # Secrets are passed only through the subprocess environment, never this file.
    openai_key = openai_summary.get_api_key() or os.environ.get("OPENAI_API_KEY", "")
    use_openai = openai_summary.get_provider() == "openai"
    openai_base_url = "" if use_openai else (
        openai_summary.get_base_url() or os.environ.get("OPENAI_BASE_URL", ""))
    if openai_base_url:
        env_lines.append(f"OPENAI_BASE_URL={openai_base_url}")
    if use_openai:
        env_lines.append("EPYON_AI_PROVIDER=openai")
    # Use the model chosen in AI settings, not the script's gpt-4o-mini default.
    openai_model = openai_summary.get_model()
    if openai_model and re.fullmatch(r"[A-Za-z0-9._:/@-]{1,100}", openai_model):
        env_lines.append(f"OPENAI_MODEL={openai_model}")
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "")

    # GitHub authentication comes only from GITHUB_TOKEN/GH_PAT in the environment.
    github_config = _read_github_config()
    github_token = github_config.get("token", "")

    _append_line(job, f"[web-ui] Initialized scan: {scan_name}")

    # ── Write scan-metadata.json so the parser can read scan_type ────────────
    import json as _json
    scan_meta = {
        "scan_type":        scan_type,
        "target_name":      target_name,
        "scan_timestamp":   datetime.now(timezone.utc).isoformat(),
        "target_directory": target_dir,
        "source_url":       target if _is_url else "",
        "epyon_version":    epyon_version,
        "triggered_by":     "web-ui",
        "layers_requested": _resolve_layers_requested(scan_type, selected_layers, run_garak, run_stig),
        "layer_scheme":     LAYER_SCHEME,
    }
    (scan_dir / "scan-metadata.json").write_text(_json.dumps(scan_meta, indent=2))

    # ── Clone git/HF target if needed ───────────────────────────
    if is_remote:
        _append_line(job, f"[web-ui] Cloning {clone_url} …")
        Path(clone_root).mkdir(parents=True, exist_ok=True)

        clone_env = dict(os.environ)
        auth_clone_url = _authenticated_clone_url(clone_url, github_token)

        # Mirror the reusable GitHub Actions workflow's clone strategy
        # (.github/workflows/epyon-scan.yml) so TruffleHog's historical
        # secret scan and Layer 7's git-log confidence scoring see the same
        # commit history here as they do in CI, instead of this path's
        # previous unconditional --depth=1 silently truncating history and
        # producing different findings for an identical target.
        if hf_match:
            # HuggingFace repos can carry huge LFS weight blobs — shallow
            # clone + blob-size limit, same as CI.
            clone_cmd = ["git", "clone", "--depth=1", "--filter=blob:limit=10m",
                         auth_clone_url, clone_root]
        else:
            clone_cmd = ["git", "clone", auth_clone_url, clone_root]

        clone_proc = await asyncio.create_subprocess_exec(
            *clone_cmd,
            env=clone_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        clone_out, clone_err = await clone_proc.communicate()
        for line in (clone_out + clone_err).decode("utf-8", errors="replace").splitlines():
            if line.strip():
                # Never let the injected token leak into job output/logs.
                if github_token:
                    line = line.replace(github_token, "***")
                _append_line(job, f"[git] {line}")
        if clone_proc.returncode != 0:
            job["status"]       = "failed"
            job["exit_code"]    = clone_proc.returncode
            job["completed_at"] = _now()
            return

    # Merge file_statistics into the scan-metadata.json written earlier
    # (before the clone, when target_dir was potentially still empty) now
    # that the final content is in place — unless this is a local_model or
    # container_image scan, which genuinely have no source checkout to
    # count and should stay "unknown" rather than a misleading 0.
    if scan_type not in ("local_model", "container_image"):
        scan_meta_path = scan_dir / "scan-metadata.json"
        try:
            scan_meta_on_disk = json.loads(scan_meta_path.read_text())
        except Exception:
            scan_meta_on_disk = {}
        scan_meta_on_disk["file_statistics"] = _compute_file_statistics(target_dir)
        scan_meta_path.write_text(json.dumps(scan_meta_on_disk, indent=2))

    env = {**os.environ,
           "CI":               "true",
           "NONINTERACTIVE":   "1",
           "DEBIAN_FRONTEND":  "noninteractive",
           "TERM":             "dumb",
           # Garak is opt-in only (layer 25). `/tmp/epyon-env` (written above
           # from env_lines) only ever *sets* RUN_GARAK=true when requested —
           # it never clears SKIP_GARAK. run_garak_layer() in
           # run-epyon-scan-ci.sh treats SKIP_GARAK as a hard stop that wins
           # over RUN_GARAK, so a stale "true" here previously made Garak
           # unrunnable from the Web UI even with the toggle enabled.
           "SKIP_GARAK":       "false" if run_garak else "true",
           "TARGET_DIR":       target_dir,
           "SCAN_DIR":         str(scan_dir),
           "SCAN_MODE":        scan_type,
           "TARGET_NAME":      target_name}
    if openai_key:
        env["OPENAI_API_KEY"] = openai_key
    if openai_base_url:
        env["OPENAI_BASE_URL"] = openai_base_url
    elif use_openai:
        # Drop any inherited local endpoint; an empty value breaks the OpenAI SDK.
        env.pop("OPENAI_BASE_URL", None)
        env["EPYON_AI_PROVIDER"] = "openai"
    env["OPENAI_MODEL"] = openai_summary.get_model()
    # Web-launched scans use the ETK STIG path (records, citation checks, locked
    # human reviews in docs/stig-reviews/); set EPYON_STIG_FORMAT=legacy to opt out.
    if not env.get("EPYON_STIG_FORMAT", "").strip():
        env["EPYON_STIG_FORMAT"] = "etk"
    env["EPYON_STIG_SAMPLES"] = str(openai_summary.get_stig_samples())
    env["EPYON_STIG_SAMPLE_TEMPERATURE"] = str(openai_summary.get_stig_sample_temperature())
    env.update(stig_policy_store.scan_env(target_name))
    if github_token:
        env["GH_PAT"] = github_token
    # Webhook configuration (optional)
    if webhook_url:
        env["EPYON_CALLBACK_URL"] = webhook_url
        env["EPYON_JOB_ID"] = job_id
        _append_line(job, f"[web-ui] Webhook configured: {webhook_url}")
    if webhook_secret:
        env["EPYON_WEBHOOK_SECRET"] = webhook_secret
        _append_line(job, f"[web-ui] Webhook secret: configured")

    # Ensure PATH includes Homebrew locations so script can find bash 4+
    current_path = env.get("PATH", "")
    homebrew_paths = "/opt/homebrew/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin"
    if current_path:
        env["PATH"] = f"{homebrew_paths}:{current_path}"
    else:
        env["PATH"] = f"{homebrew_paths}:/usr/bin:/bin"

    _env_path = _write_scan_env_file(env_lines)
    env["EPYON_ENV_FILE"] = str(_env_path)
    # Let the script's shebang and shell auto-detection handle bash selection.
    # The script contains shell auto-detection logic that finds bash 4+ and re-execs.
    # Invoking as `bash script.sh` would bypass that logic, so we invoke directly.
    try:
        proc = await asyncio.create_subprocess_exec(
            str(script_path),
            cwd=str(epyon_root),
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        procs[job_id] = proc

        async def _timeout_kill() -> None:
            await asyncio.sleep(JOB_TIMEOUT_SECONDS)
            if job["status"] == "running":
                _append_line(job, f"[epyon] Job timed out after {JOB_TIMEOUT_SECONDS // 60} minutes")
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass

        timeout_task = asyncio.create_task(_timeout_kill())

        await asyncio.gather(
            _read_stream(proc.stdout, job),
            _read_stream(proc.stderr, job),
        )

        return_code = await proc.wait()
        timeout_task.cancel()

        procs.pop(job_id, None)
        if job["status"] == "running":
            job["exit_code"]    = return_code
            job["status"]       = "completed" if return_code == 0 else "failed"
            job["completed_at"] = _now()
            if _on_scan_complete_cb:
                _on_scan_complete_cb(target_name, scan_name)

    except Exception as exc:
        procs.pop(job_id, None)
        job["status"]       = "error"
        job["error"]        = str(exc)
        job["completed_at"] = _now()
    finally:
        _env_path.unlink(missing_ok=True)


# ── Concurrency gate ─────────────────────────────────────────
# Scans are heavy (container tools, ClamAV, Sonar), so only a few run at once;
# the rest wait as "queued". Two scans of the same target and scan type never
# overlap, but different scan types on one target may.
DEFAULT_MAX_CONCURRENT = 2
MAX_CONCURRENT_CEILING = 16
SCAN_CONFIG_FILE = (Path(__file__).parent / ".." / "data" / "scan-config.json").resolve()


def _clamp_concurrency(value: Any) -> int | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return max(1, min(MAX_CONCURRENT_CEILING, n))


def _saved_max_concurrent() -> int | None:
    try:
        return _clamp_concurrency(json.loads(SCAN_CONFIG_FILE.read_text()).get("max_concurrent_scans"))
    except Exception:
        return None


def concurrency_source() -> str:
    if _saved_max_concurrent() is not None:
        return "saved"
    if _clamp_concurrency(os.environ.get("EPYON_MAX_CONCURRENT_SCANS")) is not None:
        return "env"
    return "default"


def _max_concurrent() -> int:
    """Saved Settings value, else EPYON_MAX_CONCURRENT_SCANS, else the default."""
    saved = _saved_max_concurrent()
    if saved is not None:
        return saved
    env = _clamp_concurrency(os.environ.get("EPYON_MAX_CONCURRENT_SCANS"))
    return env if env is not None else DEFAULT_MAX_CONCURRENT


def save_max_concurrent(value: int) -> int:
    n = _clamp_concurrency(value)
    if n is None:
        raise ValueError("max_concurrent_scans must be an integer")
    SCAN_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    SCAN_CONFIG_FILE.write_text(json.dumps({"max_concurrent_scans": n}, indent=2))
    return n


class _Gate:
    """Counting gate whose limit is re-read on every check, so a changed
    setting applies to queued scans without a restart."""

    def __init__(self) -> None:
        self.running = 0
        self.cond = asyncio.Condition()

    async def __aenter__(self) -> None:
        async with self.cond:
            await self.cond.wait_for(lambda: self.running < _max_concurrent())
            self.running += 1

    async def __aexit__(self, *exc: object) -> None:
        async with self.cond:
            self.running -= 1
            self.cond.notify_all()


_gate: _Gate | None = None


async def wake_queue() -> None:
    """Re-evaluate queued scans after the limit changed."""
    if _gate is not None:
        async with _gate.cond:
            _gate.cond.notify_all()


_key_locks: dict[tuple[str, str], asyncio.Lock] = {}
_reserved_job_ids: set[str] = set()
_job_id_lock = threading.Lock()


def new_job_id() -> str:
    """Timestamp id, made unique so simultaneous submissions can't collide."""
    base = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    with _job_id_lock:
        job_id, n = base, 1
        while job_id in jobs or job_id in _reserved_job_ids:
            n += 1
            job_id = f"{base}{n:02d}"
        _reserved_job_ids.add(job_id)
        return job_id


def release_job_id(job_id: str) -> None:
    with _job_id_lock:
        _reserved_job_ids.discard(job_id)


async def run_scan_job(job_id: str, target: str, scan_type: str, *args, **kwargs) -> None:
    global _gate
    if _gate is None:
        _gate = _Gate()
    job = jobs[job_id]
    lock = _key_locks.setdefault((target, scan_type), asyncio.Lock())
    try:
        async with lock:
            async with _gate:
                if job["status"] != "queued":  # cancelled while waiting
                    return
                await _run_scan_job_inner(job_id, target, scan_type, *args, **kwargs)
    finally:
        if not lock.locked() and not lock._waiters:  # type: ignore[attr-defined]
            _key_locks.pop((target, scan_type), None)


def create_job(job_id: str, target: str, scan_type: str) -> dict:
    job: dict = {
        "job_id":       job_id,
        "target":       target,
        "scan_type":    scan_type,
        "status":       "queued",
        "started_at":   _now(),
        "completed_at": None,
        "exit_code":    None,
        "output":       [],
        "error":        None,
    }
    with _job_id_lock:
        jobs[job_id] = job
        _reserved_job_ids.discard(job_id)
    return job


def cancel_job(job_id: str) -> None:
    job = jobs.get(job_id)
    if not job:
        return
    proc = procs.get(job_id)
    if proc:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        procs.pop(job_id, None)
    job["status"]       = "cancelled"
    job["completed_at"] = _now()


_APP_TS_RE = re.compile(r"^(.+)_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")


def _ai_env(env: dict[str, str], target_name: str) -> None:
    """Point a subprocess env at the AI endpoint chosen in settings (same rules as a scan)."""
    use_openai = openai_summary.get_provider() == "openai"
    base_url = "" if use_openai else (openai_summary.get_base_url() or os.environ.get("OPENAI_BASE_URL", ""))
    key = openai_summary.get_api_key() or os.environ.get("OPENAI_API_KEY", "")
    if key:
        env["OPENAI_API_KEY"] = key
    if base_url:
        env["OPENAI_BASE_URL"] = base_url
    elif use_openai:
        env.pop("OPENAI_BASE_URL", None)
        env["EPYON_AI_PROVIDER"] = "openai"
    env["OPENAI_MODEL"] = openai_summary.get_model()
    if not env.get("EPYON_STIG_FORMAT", "").strip():
        env["EPYON_STIG_FORMAT"] = "etk"
    env["EPYON_STIG_SAMPLES"] = str(openai_summary.get_stig_samples())
    env["EPYON_STIG_SAMPLE_TEMPERATURE"] = str(openai_summary.get_stig_sample_temperature())
    env.update(stig_policy_store.scan_env(target_name))


async def run_stig_rerun_job(
    job_id: str, app_name: str, parent_dir: Path, vuln_ids: list[str],
    requested_by: str, epyon_root: Path,
) -> None:
    """Reassess selected controls into a NEW scan that carries every other control forward.

    Serialised per app so two re-runs never branch from the same parent at once.
    """
    global _gate
    if _gate is None:
        _gate = _Gate()
    job = jobs[job_id]
    key = (app_name, "stig")
    lock = _key_locks.setdefault(key, asyncio.Lock())
    try:
        async with lock:
            async with _gate:
                if job["status"] != "queued":
                    return
                await _run_stig_rerun_inner(job_id, app_name, parent_dir, vuln_ids, requested_by, epyon_root)
    finally:
        if not lock.locked() and not lock._waiters:  # type: ignore[attr-defined]
            _key_locks.pop(key, None)


def _fail(job: dict, message: str) -> None:
    _append_line(job, f"[stig-rerun] ERROR: {message}")
    job["status"] = "failed"
    job["error"] = message
    job["completed_at"] = _now()


async def _run_stig_rerun_inner(
    job_id: str, app_name: str, parent_dir: Path, vuln_ids: list[str],
    requested_by: str, epyon_root: Path,
) -> None:
    job = jobs[job_id]
    job["status"] = "running"
    try:
        meta = json.loads((parent_dir / "scan-metadata.json").read_text())
    except (OSError, ValueError):
        meta = {}

    clone_root = None
    source_url = str(meta.get("source_url") or "")
    recorded_dir = str(meta.get("target_directory") or "")
    if source_url:
        clone_root = epyon_root / "tmp" / f"clone-{job_id}"
        parts = Path(recorded_dir).parts
        idx = next((i for i, part in enumerate(parts) if part.startswith("clone-")), None)
        subdir = "/".join(parts[idx + 1:]) if idx is not None else ""
        target_dir = str(clone_root / subdir) if subdir else str(clone_root)
        _append_line(job, f"[stig-rerun] Cloning {source_url} …")
        clone_root.mkdir(parents=True, exist_ok=True)
        token = _read_github_config().get("token", "")
        proc = await asyncio.create_subprocess_exec(
            "git", "clone", "--depth=1", _authenticated_clone_url(source_url, token), str(clone_root),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        out, err = await proc.communicate()
        for line in (out + err).decode("utf-8", errors="replace").splitlines():
            if line.strip():
                _append_line(job, f"[git] {line.replace(token, '***') if token else line}")
        if proc.returncode != 0:
            _fail(job, "Could not clone the repository to re-run the STIG")
            return
    elif recorded_dir and Path(recorded_dir).is_dir():
        target_dir = recorded_dir
    else:
        _fail(job, "The scanned source is no longer available; run a full STIG scan instead")
        return

    base = _APP_TS_RE.match(parent_dir.name)
    scan_name, scan_dir = _reserve_scan_dir(epyon_root, base.group(1) if base else app_name)
    version_file = epyon_root / "VERSION"
    version = version_file.read_text().strip() if version_file.exists() else "unknown"
    started = datetime.now(timezone.utc).isoformat()
    (scan_dir / "scan-metadata.json").write_text(json.dumps({
        **{k: v for k, v in meta.items() if k in ("target_name", "source_url", "target_directory", "file_statistics")},
        "scan_type": "stig",
        "scan_timestamp": started,
        "epyon_version": version,
        "triggered_by": "web-ui",
        "parent_scan_id": parent_dir.name,
        "stig_rerun": {"controls": vuln_ids, "by": requested_by, "at": started},
        "layers_requested": ["26"],
        "layer_scheme": LAYER_SCHEME,
    }, indent=2))
    job["scan_name"] = scan_name
    _append_line(job, f"[stig-rerun] New scan {scan_name} from {parent_dir.name}: {', '.join(vuln_ids)}")

    env = {**os.environ, "CI": "true", "NONINTERACTIVE": "1", "TERM": "dumb"}
    _ai_env(env, app_name)
    github_token = _read_github_config().get("token", "")
    if github_token:
        env["GH_PAT"] = github_token
    current_path = env.get("PATH", "")
    env["PATH"] = f"/opt/homebrew/bin:/usr/local/bin:{current_path}" if current_path else "/usr/local/bin:/usr/bin:/bin"
    cmd = [
        "python3", str(epyon_root / "scripts" / "shell" / "run-stig-assessment.py"),
        "--stigs-dir", env.get("STIGS_DIR") or str(epyon_root / "configuration" / "stigs"),
        "--target", target_dir, "--scan-dir", str(scan_dir), "--app-name", app_name,
        "--model", env["OPENAI_MODEL"], "--only", ",".join(vuln_ids),
        "--carry-from", str(parent_dir), "--parent-scan-id", parent_dir.name,
        "--rerun-by", requested_by,
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, cwd=str(epyon_root), env=env, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        procs[job_id] = proc

        async def _timeout_kill() -> None:
            await asyncio.sleep(JOB_TIMEOUT_SECONDS)
            if job["status"] == "running":
                _append_line(job, f"[epyon] Job timed out after {JOB_TIMEOUT_SECONDS // 60} minutes")
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass

        timeout_task = asyncio.create_task(_timeout_kill())
        await asyncio.gather(_read_stream(proc.stdout, job), _read_stream(proc.stderr, job))
        code = await proc.wait()
        timeout_task.cancel()
        procs.pop(job_id, None)
        if job["status"] == "running":
            job["exit_code"] = code
            job["completed_at"] = _now()
            if code == 0:
                job["status"] = "completed"
                if _on_scan_complete_cb:
                    _on_scan_complete_cb(app_name, scan_name)
            else:
                errors = [ln for ln in job["output"] if "[ERROR]" in ln]
                job["status"] = "failed"
                job["error"] = _ANSI_RE.sub("", errors[-1]).strip() if errors else "STIG re-run failed"
    except Exception as exc:
        procs.pop(job_id, None)
        job["status"] = "error"
        job["error"] = str(exc)
        job["completed_at"] = _now()
    finally:
        if clone_root is not None:
            shutil.rmtree(clone_root, ignore_errors=True)


async def run_self_assessment_job(
    job_id: str,
    script_path: Path,
    epyon_root: Path,
    layers: list[str] | None = None,
) -> None:
    """Run scripts/shell/run-self-assessment.sh (the fixture-based, cross-
    layer scanner validation harness) as a background job, so the Performance
    page can trigger a self-diagnostic on demand and show live step-by-step
    progress instead of requiring someone to run it from a terminal.

    `layers`, if given, restricts validation to the listed manifest layer
    numbers (e.g. ["1", "2", "3", "8", "15"]) via the harness's --layers
    flag — every other layer's underlying scan step is skipped and it's
    reported with status "skipped" rather than pass/fail/not_validated.
    Omit (or pass None/empty) to run the full self-assessment, unchanged.

    The harness itself already writes the final structured per-layer
    pass/fail/environment_limited/not_validated/skipped verdict to
    web/data/self-assessment-latest.json (read by GET
    /api/metrics/self-assessment) — this job only needs to stream the raw
    console output live so the UI can show what's currently running, and
    flip to completed/failed based on the script's exit code.
    """
    job = jobs[job_id]
    job["status"] = "running"

    env = {**os.environ,
           "CI":              "true",
           "NONINTERACTIVE":  "1",
           "DEBIAN_FRONTEND": "noninteractive",
           "TERM":            "dumb"}
    # Ensure PATH includes Homebrew locations so the script can find bash 4+,
    # matching run_scan_job's convention.
    current_path = env.get("PATH", "")
    homebrew_paths = "/opt/homebrew/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin"
    env["PATH"] = f"{homebrew_paths}:{current_path}" if current_path else f"{homebrew_paths}:/usr/bin:/bin"

    cmd = ["bash", str(script_path)]
    if layers:
        cmd += ["--layers", ",".join(str(l) for l in layers)]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(epyon_root),
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        procs[job_id] = proc

        async def _timeout_kill() -> None:
            await asyncio.sleep(JOB_TIMEOUT_SECONDS)
            if job["status"] == "running":
                _append_line(job, f"[epyon] Job timed out after {JOB_TIMEOUT_SECONDS // 60} minutes")
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass

        timeout_task = asyncio.create_task(_timeout_kill())

        await asyncio.gather(
            _read_stream(proc.stdout, job),
            _read_stream(proc.stderr, job),
        )

        return_code = await proc.wait()
        timeout_task.cancel()

        procs.pop(job_id, None)
        if job["status"] == "running":
            job["exit_code"]    = return_code
            job["status"]       = "completed" if return_code == 0 else "failed"
            job["completed_at"] = _now()

    except Exception as exc:
        procs.pop(job_id, None)
        job["status"]       = "error"
        job["error"]        = str(exc)
        job["completed_at"] = _now()
