"""
Scan tool output parsers for Epyon Web.
Reads raw tool JSON/log files from a scan directory and returns normalised findings.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

try:
    from .layers import LAYER_SCHEME, translate_legacy_layers
except ImportError:  # loaded by file path (scripts/shell/generate-dashboard.py), not as a package
    import importlib.util as _ilu

    _spec = _ilu.spec_from_file_location("epyon_layers", Path(__file__).with_name("layers.py"))
    _layers = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_layers)
    LAYER_SCHEME = _layers.LAYER_SCHEME
    translate_legacy_layers = _layers.translate_legacy_layers

# ── Severity normalisation ────────────────────────────────────

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}

def norm_sev(s: str | None) -> str:
    if not s:
        return "unknown"
    l = s.lower()
    if l == "critical":
        return "critical"
    if l == "high":
        return "high"
    if l in ("medium", "moderate"):
        return "medium"
    if l in ("low", "negligible", "info"):
        return "low"
    return "unknown"


def _determine_cve_source(data_source: str, namespace: str) -> str:
    """Determine the CVE database source from Grype/Anchore metadata."""
    data_source = data_source.lower()
    namespace = namespace.lower()
    
    # GitHub Security Advisory
    if "github" in data_source or "ghsa" in namespace:
        return "GHSA"
    
    # NVD (National Vulnerability Database)
    if "nvd" in data_source or "nvd.nist.gov" in data_source:
        return "NVD"
    
    # Alpine SecDB
    if "alpine" in namespace or "alpine" in data_source:
        return "Alpine"
    
    # Debian
    if "debian" in namespace or "debian" in data_source:
        return "Debian"
    
    # Ubuntu
    if "ubuntu" in namespace or "ubuntu" in data_source:
        return "Ubuntu"
    
    # RHEL / Red Hat
    if "rhel" in namespace or "redhat" in namespace or "rhel" in data_source:
        return "RHEL"
    
    # Default to Grype DB if we can't determine specific source
    return "Grype"


# ── Directory/path helpers ────────────────────────────────────

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME_RE = re.compile(r"^\d{2}-\d{2}-\d{2}$")


def _relative_location(scan_dir: Path, epyon_root: Path) -> str:
    """Scan dir's parent relative to the repo root, falling back to an absolute path."""
    try:
        return str(scan_dir.parent.relative_to(epyon_root))
    except ValueError:
        return str(scan_dir.parent)


def stig_record_fields(assessed: dict, control: dict) -> dict:
    """ETK record fields for one STIG control, safe to serve to the UI.

    Older scans have none of these keys; every field then falls back to an
    empty value so they still render. "Not Reviewed" is kept as the stored
    status (stig_na and stig_nr stay separate) and carries ``evidence_needed``.
    """
    def _text(value: Any, limit: int = 600) -> str:
        return value.strip()[:limit] if isinstance(value, str) else ""

    rows = []
    for item in assessed.get("changes_that_may_affect") or []:
        if isinstance(item, dict):
            rows.append({
                "change":  _text(item.get("change")),
                "where":   _text(item.get("where") or item.get("path")),
                "recheck": _text(item.get("recheck") or item.get("re_check")),
            })
    auto = assessed.get("automation_recommendation")
    automation = (
        {k: _text(auto.get(k)) for k in ("check", "data_source", "pass_fail_rule", "where_it_runs")}
        if isinstance(auto, dict) else None
    )
    evidence_needed = ""
    if assessed.get("status", "Not Reviewed") == "Not Reviewed":
        flat = " ".join(str(control.get("check_content") or control.get("title") or "").split())
        evidence_needed = re.split(r"(?<=[.!?])\s", flat, maxsplit=1)[0][:300]
    failures = assessed.get("citation_failures")
    return {
        "changes_that_may_affect":   rows[:10],
        "automation_recommendation": automation,
        "evidence_needed":           evidence_needed,
        "verification_note":         _text(assessed.get("verification_note")),
        "citation_failures":         [_text(f, 300) for f in failures[:10]] if isinstance(failures, list) else [],
        "needs_owner_confirmation":  bool(assessed.get("needs_owner_confirmation", False)),
        "reopened_reason":           _text(assessed.get("reopened_reason")),
        "downgraded_from":           _text(assessed.get("downgraded_from"), 40),
        "human_reviewed":            bool(assessed.get("locked_by_human", False)),
        "owner":                     _text(assessed.get("owner"), 80),
        "assessment_method":         _text(assessed.get("assessment_method")),
        "component_statuses":        [
            {k: _text(c.get(k)) for k in ("component", "status", "note")}
            for c in assessed.get("component_statuses") or [] if isinstance(c, dict)
        ][:8] if isinstance(assessed.get("component_statuses"), list) else [],
    }


def parse_dir_name(name: str) -> dict:
    parts = name.split("_")
    if len(parts) >= 3:
        time_part = parts[-1]
        date_part = parts[-2]
        if _DATE_RE.match(date_part) and _TIME_RE.match(time_part):
            ts = f"{date_part}T{time_part.replace('-', ':')}"
            if len(parts) == 3:
                return {"target": parts[0], "user": "", "timestamp": ts}
            user   = parts[-3]
            target = "_".join(parts[:-3])
            return {"target": target, "user": user, "timestamp": ts}
    return {"target": name, "user": "", "timestamp": ""}


def find_scan_dirs(epyon_root: Path, days: int = 0) -> list[Path]:
    """
    Find all scan directories within epyon_root.
    
    Args:
        epyon_root: Root directory of the Epyon installation
        days: If > 0, only return scans from the last N days (based on directory name timestamp)
    
    Returns:
        List of Path objects for scan directories, sorted by name (chronological)
    """
    search = [
        epyon_root / "scans",
        epyon_root / "baseline" / "scans",
        epyon_root / "scripts" / "scans",
    ]
    
    # Calculate cutoff date if filtering by days
    cutoff_date = None
    if days > 0:
        from datetime import datetime, timedelta, timezone
        cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days)
        cutoff_date = cutoff_dt.strftime("%Y-%m-%d")
    
    dirs: list[Path] = []
    for base in search:
        if not base.exists():
            continue
        try:
            entries = sorted(base.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name.startswith("."):
                continue
            # Self-assessment (scripts/shell/run-self-assessment.sh) runs a
            # real full scan into scans/self-assessment_<user>_<timestamp>/
            # to validate scanner layers against a synthetic fixture, then
            # deletes that directory as soon as it finishes comparing
            # results (unless invoked with --keep-scan, which this glob
            # can't distinguish anyway). Surfacing it in scan listings
            # (Scan Integrity Check, Applications, Scans) creates a race:
            # a user can click into it while it's still running or in the
            # ~60s post-completion cache window, then hit a 404 "Scan not
            # found" once the harness's cleanup step removes it. It's
            # synthetic housekeeping data, not a real target scan, so it's
            # excluded from every consumer of find_scan_dirs() outright.
            if entry.name.startswith("self-assessment_"):
                continue
            try:
                if not entry.is_dir():
                    continue
                # Ensure it's inside epyon_root (path traversal guard)
                entry.resolve().relative_to(epyon_root.resolve())
                
                # Filter by date if requested
                if cutoff_date:
                    parsed = parse_dir_name(entry.name)
                    scan_date = parsed.get("timestamp", "")[:10]  # YYYY-MM-DD
                    if scan_date and scan_date < cutoff_date:
                        continue  # Skip scans older than cutoff
                
                dirs.append(entry)
            except (OSError, ValueError):
                continue
    return dirs


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _json_files_in(directory: Path, skip_symlinks: bool = True) -> list[Path]:
    if not directory.exists():
        return []
    try:
        return [
            f for f in sorted(directory.iterdir())
            if f.suffix == ".json"
            and "statistics" not in f.name
            and (not skip_symlinks or not f.is_symlink())
            and f.is_file()
        ]
    except OSError:
        return []


# ── Per-tool parsers ──────────────────────────────────────────

def parse_trivy_dir(scan_dir: Path) -> list[dict]:
    findings = []
    for file in _json_files_in(scan_dir / "trivy"):
        raw = _read_json(file)
        if not raw or not raw.get("SchemaVersion"):
            continue
        for result in raw.get("Results", []):
            for v in result.get("Vulnerabilities") or []:
                cvss_sources = v.get("CVSS") or {}
                # Prefer NVD's CVSS entry, then GHSA's, then Red Hat's.
                cvss_primary = cvss_sources.get("nvd") or cvss_sources.get("ghsa") or cvss_sources.get("redhat") or {}
                # For Trivy, we default to "Trivy" since it doesn't expose source metadata
                findings.append({
                    "tool": "Trivy",
                    "id": v.get("VulnerabilityID", ""),
                    "severity": norm_sev(v.get("Severity")),
                    "package": v.get("PkgName", ""),
                    "version": v.get("InstalledVersion", ""),
                    "fixed_version": v.get("FixedVersion", ""),
                    "title": v.get("Title") or v.get("Description", ""),
                    "description": v.get("Description", ""),
                    "target": result.get("Target", ""),
                    "references": (v.get("References") or [])[:3],
                    "cve_source": "Trivy",
                    "cvss_score": cvss_primary.get("V3Score"),
                    "cvss_vector": cvss_primary.get("V3Vector", ""),
                })
    return findings


def parse_grype_dir(scan_dir: Path) -> list[dict]:
    findings = []
    for file in _json_files_in(scan_dir / "grype"):
        raw = _read_json(file)
        if not raw or not isinstance(raw.get("matches"), list):
            continue
        for m in raw["matches"]:
            vuln = m.get("vulnerability", {})
            art  = m.get("artifact", {})
            locs = art.get("locations") or []
            fix_vers = (vuln.get("fix") or {}).get("versions") or []
            
            # Determine CVE source from dataSource and namespace
            data_source = vuln.get("dataSource", "")
            namespace = vuln.get("namespace", "")
            cve_source = _determine_cve_source(data_source, namespace)
            cvss0 = (vuln.get("cvss") or [{}])[0]

            findings.append({
                "tool": "Grype",
                "id": vuln.get("id", ""),
                "severity": norm_sev(vuln.get("severity")),
                "package": art.get("name", ""),
                "version": art.get("version", ""),
                "fixed_version": fix_vers[0] if fix_vers else "",
                "title": vuln.get("description", ""),
                "description": vuln.get("description", ""),
                "target": locs[0].get("path", "") if locs else "",
                "references": (vuln.get("urls") or [])[:3],
                "cve_source": cve_source,
                "cvss_score": (cvss0.get("metrics") or {}).get("baseScore"),
                "cvss_vector": cvss0.get("vector", ""),
            })
    return findings


# Unverified detections follow generate-scan-findings-summary.sh: only these
# detectors are escalated; other unverified hits (custom regexes like
# HardcodedPassword, example/test values) are informational so they don't fail the gate.
_TRUFFLEHOG_UNVERIFIED_SEVERITY = {"PrivateKey": "high", "Postgres": "medium", "GitHubOauth2": "medium"}


def _trufflehog_severity(detector_name: str, verified: bool) -> str:
    if verified:
        return "critical"
    return _TRUFFLEHOG_UNVERIFIED_SEVERITY.get(detector_name, "low")


def parse_trufflehog_dir(scan_dir: Path) -> list[dict]:
    findings = []
    directory = scan_dir / "trufflehog"
    if not directory.exists():
        return findings
    scan_id = scan_dir.name
    for file in directory.iterdir():
        if not file.name.endswith(".json"):
            continue
        if file.name.startswith(f"{scan_id}_"):
            continue
        try:
            for line in file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                # Handle both single objects and arrays
                if isinstance(obj, list):
                    objects = obj
                else:
                    objects = [obj]
                
                for item in objects:
                    if not isinstance(item, dict) or not item.get("DetectorName"):
                        continue
                    meta = (item.get("SourceMetadata") or {}).get("Data") or {}
                    fs_data = meta.get("Filesystem") or meta.get("Git") or {}
                    verified = bool(item.get("Verified"))
                    # User-defined detectors all report DetectorName "CustomRegex";
                    # the configured detector name lives in ExtraData.name.
                    detector = item.get("DetectorName", "SECRET")
                    if detector == "CustomRegex":
                        detector = (item.get("ExtraData") or {}).get("name") or detector
                    file_path = fs_data.get("file") or fs_data.get("path", "")
                    
                    # Strip /workspace/ prefix added by Docker volume mount
                    if file_path.startswith("/workspace/"):
                        file_path = file_path[len("/workspace/"):]
                    
                    line_num = fs_data.get("line", "")
                    
                    # Build location string with file path and line number
                    location = file_path
                    if file_path and line_num:
                        location = f"{file_path}#L{line_num}"
                    
                    findings.append({
                        "tool": "TruffleHog",
                        "id": detector,
                        "severity": _trufflehog_severity(item.get("DetectorName", ""), verified),
                        "package": detector,
                        "version": "",
                        "fixed_version": "",
                        "title": f"{'Verified' if verified else 'Unverified'} secret: {detector}",
                        "description": (
                            f"Detector: {detector}. "
                            f"File: {file_path}. "
                            f"Line: {line_num or '?'}"
                        ),
                        "target": file_path,
                        "location": location,
                        "line":   line_num,
                        "references": [],
                    })
        except OSError:
            continue
    return findings


def parse_checkov_dir(scan_dir: Path) -> list[dict]:
    findings = []
    directory = scan_dir / "checkov"
    if not directory.exists():
        return findings

    scan_id = scan_dir.name
    candidates: list[Path] = []

    try:
        entries = list(directory.iterdir())
    except OSError:
        return findings

    for entry in entries:
        if entry.name.startswith(f"{scan_id}_"):
            continue
        try:
            entry.stat()
        except OSError:
            continue
        if entry.is_dir() and entry.name.endswith(".json"):
            inner = entry / "results_json.json"
            if inner.exists():
                candidates.append(inner)
        elif entry.is_file() and entry.name.endswith(".json") and "statistics" not in entry.name:
            candidates.append(entry)

    for file in candidates:
        raw = _read_json(file)
        if not isinstance(raw, list):
            continue
        for section in raw:
            for check in (section.get("results") or {}).get("failed_checks") or []:
                raw_sev = check.get("severity") or (
                    (check.get("check_result") or {}).get("severity")
                )
                sev = norm_sev(raw_sev)
                if sev == "unknown":
                    sev = "medium"
                line_range = check.get("file_line_range") or []
                file_path = check.get("file_path", "")
                resource = check.get("resource", "")
                
                # Build location string with file path and line range
                location = file_path
                if line_range:
                    if len(line_range) == 2:
                        location = f"{file_path}#L{line_range[0]}-L{line_range[1]}"
                    elif len(line_range) == 1:
                        location = f"{file_path}#L{line_range[0]}"
                
                # Build description with check name and resource context
                check_name = check.get("check_name") or check.get("check_id", "")
                description = check_name
                if resource:
                    description = f"{check_name} — Resource: {resource}"
                if file_path and line_range:
                    line_range_str = '-'.join(str(x) for x in line_range)
                    description = f"{check_name} — {file_path}:{line_range_str}"
                    if resource:
                        description = f"{check_name} — Resource: {resource} in {file_path}:{line_range_str}"
                
                findings.append({
                    "tool": "Checkov",
                    "id": check.get("check_id", ""),
                    "severity": sev,
                    "package": file_path,
                    "version": "",
                    "fixed_version": "",
                    "title": check_name,
                    "description": description,
                    "target": file_path,
                    "location": location,
                    "resource": resource,
                    "file_line_range": line_range,
                    "references": [check["guideline"]] if check.get("guideline") else [],
                })
    return findings


def parse_clamav_dir(scan_dir: Path) -> list[dict]:
    findings = []
    directory = scan_dir / "clamav"
    if not directory.exists():
        return findings

    log_content = ""
    for candidate in ["clamav-detailed.log", "scan.log"]:
        f = directory / candidate
        if f.exists():
            try:
                log_content = f.read_text(encoding="utf-8", errors="replace")
                break
            except OSError:
                pass

    found_re = re.compile(r"^(.+?):\s+(.+?)\s+FOUND\s*$", re.MULTILINE)
    for m in found_re.finditer(log_content):
        file_path = m.group(1).strip()
        sig       = m.group(2).strip()
        findings.append({
            "tool": "ClamAV",
            "id": sig,
            "severity": "critical",
            "package": os.path.basename(file_path),
            "version": "",
            "fixed_version": "",
            "title": f"Malware detected: {sig}",
            "description": f"File: {file_path}  Signature: {sig}",
            "target": file_path,
            "references": [],
        })
    return findings


def parse_anchore_dir(scan_dir: Path) -> list[dict]:
    findings = []
    anchore_dir = scan_dir / "anchore"
    files: list[Path] = []

    fs_file = anchore_dir / "anchore-filesystem-results.json"
    if fs_file.exists():
        files.append(fs_file)

    images_dir = anchore_dir / "images"
    if images_dir.exists():
        files.extend(_json_files_in(images_dir))

    for file in files:
        raw = _read_json(file)
        if not raw:
            continue
        for m in raw.get("matches") or []:
            vuln = m.get("vulnerability", {})
            art  = m.get("artifact", {})
            locs = art.get("locations") or []
            fix_vers = (vuln.get("fix") or {}).get("versions") or []
            
            # Determine CVE source from dataSource and namespace
            data_source = vuln.get("dataSource", "")
            namespace = vuln.get("namespace", "")
            cve_source = _determine_cve_source(data_source, namespace)
            cvss0 = (vuln.get("cvss") or [{}])[0]
            
            findings.append({
                "tool": "Anchore",
                "id": vuln.get("id", ""),
                "severity": (vuln.get("severity") or "unknown").lower(),
                "package": art.get("name", ""),
                "version": art.get("version", ""),
                "fixed_version": fix_vers[0] if fix_vers else "",
                "title": vuln.get("description") or vuln.get("id", ""),
                "description": vuln.get("description", ""),
                "target": locs[0].get("path", "") if locs else "",
                "references": vuln.get("urls") or [],
                "cve_source": cve_source,
                "cvss_score": (cvss0.get("metrics") or {}).get("baseScore"),
                "cvss_vector": cvss0.get("vector", ""),
            })
    return findings


def parse_xeol_dir(scan_dir: Path) -> list[dict]:
    findings = []
    for file in _json_files_in(scan_dir / "xeol"):
        raw = _read_json(file)
        if not raw:
            continue
        for m in raw.get("matches") or []:
            pkg  = m.get("artifact") or m.get("package") or {}
            eol  = m.get("eol") or {}
            locs = pkg.get("locations") or []
            eol_date = eol.get("eolDate", "")
            findings.append({
                "tool": "Xeol",
                "id": f"EOL:{eol_date}" if eol_date else "EOL",
                "severity": "high",
                "package": pkg.get("name", ""),
                "version": pkg.get("version", ""),
                "fixed_version": "",
                "title": f"End-of-life: {pkg.get('name', '')}@{pkg.get('version', '')}",
                "description": (
                    f"{pkg.get('name', '')}@{pkg.get('version', '')} reached end-of-life"
                    + (f" on {eol_date}" if eol_date else "")
                ),
                "target": locs[0].get("path", "") if locs else "",
                "references": [],
            })
    return findings


def parse_pip_audit_dir(scan_dir: Path) -> list[dict]:
    """Parse pip-audit direct dependency scan results.
    
    Reads pip-audit-consolidated-results.json which contains scan_results
    with vulnerability findings for Python dependencies.
    """
    findings = []
    pip_audit_dir = scan_dir / "pip-audit"
    if not pip_audit_dir.exists():
        return findings
    
    consolidated = pip_audit_dir / "pip-audit-consolidated-results.json"
    if not consolidated.exists():
        return findings
    
    raw = _read_json(consolidated)
    if not raw:
        return findings
    
    for scan_result in raw.get("scan_results") or []:
        file_path = scan_result.get("file", "")
        results = scan_result.get("results") or []
        
        for vuln in results:
            # pip-audit provides: id, name, v (version), description, fix_versions, published, advisory
            fix_versions = vuln.get("fix_versions") or []
            # Infer severity: if fix available -> medium, else -> high
            severity = "medium" if fix_versions else "high"
            
            findings.append({
                "tool": "pip-audit",
                "id": vuln.get("id", ""),
                "severity": severity,
                "package": vuln.get("name", ""),
                "version": vuln.get("v", ""),
                "fixed_version": fix_versions[0] if fix_versions else "",
                "title": vuln.get("id", ""),
                "description": vuln.get("description", ""),
                "target": file_path,
                "references": [vuln.get("advisory")] if vuln.get("advisory") else [],
                "cve_source": "OSV",
            })
    
    return findings


def parse_npm_audit_dir(scan_dir: Path) -> list[dict]:
    """Parse npm audit results (lockfile-less aware Node.js SCA)."""
    findings: list[dict] = []
    consolidated = scan_dir / "npm-audit" / "npm-audit-consolidated-results.json"
    raw = _read_json(consolidated) if consolidated.exists() else None
    if not raw:
        return findings
    sev_map = {"critical": "critical", "high": "high", "moderate": "medium", "low": "low"}
    for scan_result in raw.get("scan_results") or []:
        for vuln in scan_result.get("results") or []:
            fixed = bool(vuln.get("fix_available"))
            findings.append({
                "tool": "npm-audit",
                "id": vuln.get("id", ""),
                "severity": sev_map.get((vuln.get("severity") or "").lower(), "medium"),
                "package": vuln.get("name", ""),
                "version": vuln.get("v", ""),
                "fixed_version": "available" if fixed else "",
                "title": vuln.get("title") or vuln.get("id", ""),
                "description": vuln.get("title", ""),
                "target": scan_result.get("file", ""),
                "references": [vuln.get("advisory")] if vuln.get("advisory") else [],
                "cve_source": "OSV",
            })
    return findings


def parse_semgrep_dir(scan_dir: Path) -> list[dict]:
    """Parse Semgrep SAST results (code-level vulnerabilities and secrets)."""
    findings: list[dict] = []
    results_file = scan_dir / "semgrep" / "semgrep-results.json"
    raw = _read_json(results_file) if results_file.exists() else None
    if not raw:
        return findings
    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    for r in raw.get("results") or []:
        extra = r.get("extra") or {}
        rule_id = r.get("check_id", "")
        line = (r.get("start") or {}).get("line", 0)
        cwe = (extra.get("metadata") or {}).get("cwe") or []
        findings.append({
            "tool": "semgrep",
            "id": rule_id,
            "severity": sev_map.get(extra.get("severity", ""), "medium"),
            "package": "",
            "version": "",
            "fixed_version": "",
            "title": rule_id.split(".")[-1],
            "description": extra.get("message", ""),
            "target": f"{r.get('path', '')}:{line}",
            "references": [cwe[0] if isinstance(cwe, list) else cwe] if cwe else [],
            "cve_source": "code",
        })
    return findings


def parse_safety_dir(scan_dir: Path) -> list[dict]:
    """Parse Safety Python vulnerability scan results.
    
    Reads safety-consolidated-results.json which contains scan_results
    with vulnerability findings from Safety's vulnerability database.
    """
    findings = []
    safety_dir = scan_dir / "safety"
    if not safety_dir.exists():
        return findings
    
    consolidated = safety_dir / "safety-consolidated-results.json"
    if not consolidated.exists():
        return findings
    
    raw = _read_json(consolidated)
    if not raw:
        return findings
    
    for scan_result in raw.get("scan_results") or []:
        file_path = scan_result.get("file", "")
        results = scan_result.get("results") or []
        
        for vuln in results:
            # Safety provides: advisory_id/id, package, installed_version, safe_version, severity, advisory
            severity = (vuln.get("severity") or "medium").lower()
            safe_version = vuln.get("safe_version") or ""
            
            findings.append({
                "tool": "safety",
                "id": vuln.get("advisory_id") or vuln.get("id", ""),
                "severity": severity,
                "package": vuln.get("package", ""),
                "version": vuln.get("installed_version", ""),
                "fixed_version": safe_version,
                "title": vuln.get("advisory_id") or vuln.get("id", ""),
                "description": vuln.get("advisory", ""),
                "target": file_path,
                "references": [],
                "cve_source": "Safety DB",
            })
    
    return findings


def parse_network_discovery_dir(scan_dir: Path) -> dict | None:
    """Return normalized network-discovery data, or None if not present."""
    result_file = scan_dir / "network" / "network-discovery.json"
    if not result_file.exists():
        return None
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict):
        return None
    summary = raw.get("summary") or {}
    sd      = raw.get("static_discovery") or {}
    active  = raw.get("active_scan") or {}

    # Flatten docker-compose service/port entries into a simple list
    compose_ports: list[dict] = []
    for compose_file in (sd.get("docker_compose") or []):
        for svc in (compose_file.get("services") or []):
            for p in (svc.get("ports") or []):
                compose_ports.append({
                    "file":    compose_file.get("file", ""),
                    "service": svc.get("name", ""),
                    "port":    p.get("container_port"),
                    "mapping": p.get("mapping", ""),
                })

    # Flatten dockerfile EXPOSE entries
    dockerfile_ports: list[dict] = []
    for df in (sd.get("dockerfiles") or []):
        for p in (df.get("ports") or []):
            dockerfile_ports.append({
                "file": df.get("file", ""),
                "port": p.get("port") or p,
            })

    # Kubernetes / Helm ports
    k8s_ports: list[dict] = []
    for obj in (sd.get("kubernetes") or []):
        for p in (obj.get("ports") or []):
            k8s_ports.append({"file": obj.get("file", ""), "port": p.get("port") or p})
    for chart in (sd.get("helm_charts") or []):
        for p in (chart.get("ports") or []):
            k8s_ports.append({"file": chart.get("file", ""), "port": p.get("port") or p})

    # App config / .env ports
    config_ports: list[dict] = []
    for cfg in list(sd.get("app_configs") or []) + list(sd.get("env_files") or []):
        for p in (cfg.get("ports") or []):
            config_ports.append({"file": cfg.get("file", ""), "port": p.get("port") or p})

    return {
        "total_ports":    summary.get("total_ports_discovered", 0),
        "unique_ports":   summary.get("unique_ports", []),
        "protocols":      summary.get("protocols", []),
        "services":       summary.get("inferred_services", []),
        "static_sources": summary.get("static_sources_found", 0),
        "active_scan_run": summary.get("active_scan_run", False),
        "compose_ports":   compose_ports,
        "dockerfile_ports": dockerfile_ports,
        "k8s_ports":       k8s_ports,
        "config_ports":    config_ports,
        "active_results":  active,
    }


def parse_picklescan_dir(scan_dir: Path) -> list[dict]:
    """Parse Layer 20 (Enhanced) - Comprehensive Model File Analysis.
    
    Returns normalized findings list from picklescan-results.json.
    Supports multi-format detection: pickle, pytorch, onnx, tensorflow, config.
    """
    result_file = scan_dir / "picklescan" / "picklescan-results.json"
    if not result_file.exists():
        return []
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict):
        return []
    
    findings = []
    for finding in raw.get("findings", []):
        findings.append({
            "tool": "picklescan",
            "id": f"picklescan_{finding.get('type', 'unknown')}_{finding.get('file', 'unknown')}",
            "type": finding.get("type", "unknown"),
            "severity": norm_sev(finding.get("severity")),
            "file": finding.get("file", ""),
            "description": finding.get("description", ""),
            "evidence": finding.get("evidence", ""),
            "target": finding.get("file", ""),
        })
    return findings


def parse_coverage_dir(scan_dir: Path) -> dict | None:
    """Return normalized test coverage data from coverage/coverage-summary.json,
    or extract coverage % from sonar/sonar-analysis-results.json as a fallback.
    Returns None when no coverage data is available.
    """
    summary_file = scan_dir / "coverage" / "coverage-summary.json"
    if summary_file.exists():
        data = _read_json(summary_file)
        if data and isinstance(data, dict) and data.get("status") not in ("not_detected", None):
            return {
                "percentage":        round(float(data.get("percentage", 0)), 2),
                "language":          data.get("language", "unknown"),
                "framework":         data.get("framework", "unknown"),
                "lines_covered":     int(data.get("lines_covered", 0)),
                "lines_total":       int(data.get("lines_total", 0)),
                "branches_covered":  int(data.get("branches_covered", 0)),
                "branches_total":    int(data.get("branches_total", 0)),
                "status":            data.get("status", "success"),
                "timestamp":         data.get("timestamp", ""),
                "source":            "coverage-scan",
            }

    # Fallback: SonarQube metrics
    sonar_results = _read_json(scan_dir / "sonar" / "sonar-analysis-results.json")
    if sonar_results and isinstance(sonar_results, dict):
        pct: float | None = None
        measures = (sonar_results.get("component") or {}).get("measures", [])
        for m in measures:
            if m.get("metric") == "coverage":
                try:
                    pct = round(float(m["value"]), 2)
                except (KeyError, ValueError, TypeError):
                    pass
                break
        # Flat format produced by older run-sonar-analysis.sh versions
        if pct is None and "coverage" in sonar_results:
            try:
                pct = round(float(sonar_results["coverage"]), 2)
            except (ValueError, TypeError):
                pass
        if pct is not None:
            return {
                "percentage": pct,
                "language":   "unknown",
                "framework":  "sonarqube",
                "source":     "sonarqube",
            }

    return None


def parse_modelcard_dir(scan_dir: Path) -> dict | None:
    """Return the normalized model card compliance result dict, or None if not present."""
    result_file = scan_dir / "modelcard" / "modelcard-results.json"
    if not result_file.exists():
        return None
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict):
        return None
    return {
        "status":       raw.get("status", "unknown"),
        "file_checked": raw.get("file_checked"),
        "passed":       raw.get("passed", 0),
        "failed":       raw.get("failed", 0),
        "warnings":     raw.get("warnings", 0),
        "findings":     raw.get("findings", []),
        "generated_at": raw.get("generated_at", ""),
    }


def parse_model_provenance_dir(scan_dir: Path) -> list[dict]:
    """Parse Layer 22 - Model Provenance & Threat Intelligence.
    
    Returns normalized findings list from model-provenance-results.json.
    Validates model signatures, author reputation, and threat intelligence.
    """
    result_file = scan_dir / "model-provenance" / "model-provenance-results.json"
    if not result_file.exists():
        return []
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict):
        return []
    
    findings = []
    for finding in raw.get("findings", []):
        findings.append({
            "tool": "model-provenance",
            "id": f"provenance_{finding.get('type', 'unknown')}_{finding.get('file', 'unknown')}",
            "type": finding.get("type", "unknown"),
            "severity": norm_sev(finding.get("severity")),
            "file": finding.get("file", ""),
            "description": finding.get("description", ""),
            "evidence": finding.get("evidence", ""),
            "target": finding.get("file", ""),
        })
    return findings


def parse_inference_security_dir(scan_dir: Path) -> list[dict]:
    """Parse Layer 23 - Inference Environment Security.
    
    Returns normalized findings list from inference-security-results.json.
    Analyzes Dockerfile, docker-compose, and Kubernetes manifests for misconfigurations.
    """
    result_file = scan_dir / "inference-security" / "inference-security-results.json"
    if not result_file.exists():
        return []
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict):
        return []
    
    findings = []
    for finding in raw.get("findings", []):
        findings.append({
            "tool": "inference-security",
            "id": f"inference_{finding.get('type', 'unknown')}_{finding.get('file', 'unknown')}",
            "type": finding.get("type", "unknown"),
            "severity": norm_sev(finding.get("severity")),
            "file": finding.get("file", ""),
            "description": finding.get("description", ""),
            "evidence": finding.get("evidence", ""),
            "target": finding.get("file", ""),
        })
    return findings


def parse_ml_runtime_dir(scan_dir: Path) -> list[dict]:
    """Parse Layer 24 - ML Runtime Behavioral Analysis.
    
    Returns normalized findings list from ml-runtime-analysis-results.json.
    Detects malicious runtime behavior via sandboxed model execution.
    """
    result_file = scan_dir / "ml-runtime" / "ml-runtime-analysis-results.json"
    if not result_file.exists():
        return []
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict):
        return []
    
    findings = []
    for finding in raw.get("findings", []):
        findings.append({
            "tool": "ml-runtime",
            "id": f"runtime_{finding.get('type', 'unknown')}_{finding.get('file', 'unknown')}",
            "type": finding.get("type", "unknown"),
            "severity": norm_sev(finding.get("severity")),
            "file": finding.get("file", ""),
            "description": finding.get("description", ""),
            "evidence": finding.get("evidence", ""),
            "target": finding.get("file", ""),
        })
    return findings


def parse_pqc_readiness_dir(scan_dir: Path) -> Optional[dict]:
    """Parse Layer 19 - Post-Quantum Cryptography (PQC) Readiness.

    Returns the readiness level, crypto inventory, adoption signals and normalized
    findings from pqc-readiness-results.json, or None when the layer did not run.
    Findings are advisory migration items; they are not CVEs and are not synced to Jira.
    """
    result_file = scan_dir / "pqc-readiness" / "pqc-readiness-results.json"
    if not result_file.exists():
        return None
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict) or raw.get("status") != "completed":
        return None

    findings = []
    for finding in raw.get("findings", []):
        findings.append({
            "tool": "pqc-readiness",
            "id": f"pqc_{finding.get('rule_id', 'unknown')}_{finding.get('file', 'unknown')}",
            "type": finding.get("type", "crypto_quantum_risk"),
            "severity": norm_sev(finding.get("severity")),
            "algorithm": finding.get("algorithm", ""),
            "category": finding.get("category", ""),
            "confidence": finding.get("confidence", "medium"),
            "file": finding.get("file", ""),
            "line": finding.get("line"),
            "occurrences": finding.get("occurrences", 1),
            "description": finding.get("description", ""),
            "evidence": finding.get("evidence", ""),
            "remediation": finding.get("remediation", []),
            "target": finding.get("file", ""),
        })
    return {
        "readiness": raw.get("readiness", {}),
        "inventory": raw.get("inventory", {}),
        "pqc_adoption": raw.get("pqc_adoption", {}),
        "summary": raw.get("summary", {}),
        "findings": findings,
    }


def parse_agent_preflight_dir(scan_dir: Path) -> Optional[dict]:
    """Parse Layer 27 - Agent Preflight Policy Check.

    Returns overall status, summary counts and per-check results from
    agent-preflight-results.json, or None when the layer did not run. Checks are
    advisory; they are not CVEs and are not synced to Jira.
    """
    result_file = scan_dir / "agent-preflight" / "agent-preflight-results.json"
    if not result_file.exists():
        return None
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict) or raw.get("status") != "completed":
        return None
    return {
        "overall": raw.get("overall", "warn"),
        "mode": raw.get("mode", "advisory"),
        "policy_file": raw.get("policy_file"),
        "policy": raw.get("policy", {}),
        "web_target": raw.get("web_target"),
        "summary": raw.get("summary", {}),
        "checks": raw.get("checks", []),
    }


def parse_mobile_code_dir(scan_dir: Path) -> list[dict]:
    """Parse Layer 12 mobile code detection results from mobile-code-results.json.
    
    Returns a list of mobile code findings with approval status.
    Each finding includes:
      - type: mobile code type (javascript_web, java_applet, flash, etc.)
      - file: path to file containing mobile code
      - line: line number (0 for file-level detections)
      - description: human-readable description
      - risk_level: critical/high/medium/low
      - category: DoD mobile code category (Category 1A, 1B, 2, etc.)
      - approval_status: approved/requires_approval/unapproved
      - requires_authorization: boolean flag
      - evidence: code snippet or file signature
    """
    mobile_code_file = scan_dir / "mobile-code-results.json"
    if not mobile_code_file.exists():
        return []
    
    try:
        with open(mobile_code_file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    
    findings = []
    for raw_finding in data.get("findings", []):
        # Map risk level to severity (for consistency with other tools)
        risk_level = raw_finding.get("risk_level", "medium")
        severity_map = {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
        }
        severity = severity_map.get(risk_level, "medium")
        
        finding = {
            "id": f"mobile_code_{raw_finding.get('type', 'unknown')}_{raw_finding.get('line', 0)}",
            "tool": "mobile-code",
            "type": raw_finding.get("type", "unknown"),
            "severity": severity,
            "risk_level": risk_level,
            "category": raw_finding.get("category", "Unknown"),
            "file": raw_finding.get("file", ""),
            "line": raw_finding.get("line", 0),
            "description": raw_finding.get("description", ""),
            "evidence": raw_finding.get("evidence", ""),
            "approval_status": raw_finding.get("approval_status", "unapproved"),
            "requires_authorization": raw_finding.get("requires_authorization", True),
            "match_type": raw_finding.get("match_type", ""),
        }
        
        # Add extension-specific fields if present
        if "extension_name" in raw_finding:
            finding["extension_name"] = raw_finding["extension_name"]
            finding["extension_version"] = raw_finding.get("extension_version", "")
        
        findings.append(finding)
    
    return findings


def count_suppressed_instances(scan_dir: Path) -> int:
    """Count raw suppression instances in suppressed-findings.md (one per rule firing, not deduplicated)."""
    md_file = scan_dir / "suppressed-findings.md"
    if not md_file.exists():
        return 0
    count = 0
    with md_file.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("## Suppressed:"):
                count += 1
    return count


def parse_build_evidence(scan_dir: Path) -> dict:
    """Parse container image build, SLSA provenance, and image signature evidence."""
    build_dir = scan_dir / "build"
    summary_file = build_dir / "build-summary.json"
    digest_file = build_dir / "image-digest.txt"
    manifest_file = build_dir / "oci-manifest.json"
    provenance_file = scan_dir / "provenance.json"
    sig_file = scan_dir / "image.sig"

    build_info = None
    if summary_file.exists():
        try:
            with open(summary_file, "r", encoding="utf-8") as f:
                build_info = json.load(f)
        except Exception:
            pass

    digest = None
    if digest_file.exists():
        try:
            digest = digest_file.read_text(encoding="utf-8").strip()
        except Exception:
            pass

    has_manifest = manifest_file.exists()
    
    provenance_info = None
    if provenance_file.exists():
        try:
            with open(provenance_file, "r", encoding="utf-8") as f:
                provenance_info = json.load(f)
        except Exception:
            pass

    sig_info = None
    if sig_file.exists():
        try:
            with open(sig_file, "r", encoding="utf-8") as f:
                sig_info = json.load(f)
        except Exception:
            pass

    return {
        "build": build_info,
        "digest": digest,
        "has_manifest": has_manifest,
        "provenance": provenance_info,
        "signature": sig_info,
        "artifacts": {
            "image_digest": digest is not None,
            "oci_manifest": has_manifest,
            "dockerfile": (build_dir / "Dockerfile").exists(),
            "build_log": (build_dir / "build.log").exists(),
            "slsa_provenance": provenance_file.exists(),
            "image_signature": sig_file.exists(),
            "sbom": (scan_dir / "sbom").is_dir(),
            "vuln_scans": (
                (scan_dir / "grype").is_dir()
                or (scan_dir / "trivy").is_dir()
                or (scan_dir / "clamav").is_dir()
            ),
            "scan_manifest": (scan_dir / "scan-manifest.json").exists(),
            "suppression_audit": (scan_dir / "suppressed-findings.md").exists(),
            "vex_justification": (scan_dir / "grype" / "vex-applied-results.json").exists(),
        }
    }


def parse_ssp_evidence_matrix(scan_dir: Path) -> dict:
    """Map scan evidence artifacts to NIST SP 800-53 / FedRAMP controls for SSP/ATO documentation."""
    scan_id = scan_dir.name
    manifest_data = _read_json(scan_dir / "scan-manifest.json") or {}
    file_hashes = manifest_data.get("file_hashes") or {}

    def _get_hash(rel_path: str) -> str | None:
        if rel_path in file_hashes:
            return file_hashes[rel_path]
        target_file = scan_dir / rel_path
        if target_file.is_file():
            try:
                import hashlib
                h = hashlib.sha256(target_file.read_bytes()).hexdigest()
                return f"sha256:{h}"
            except Exception:
                pass
        return None

    def _check_artifact(rel_path: str) -> tuple[bool, str | None]:
        p = scan_dir / rel_path
        exists = p.exists()
        h = _get_hash(rel_path) if exists else None
        return exists, h

    controls = []

    # CM-2 Baseline Configuration
    c_docker_exists, c_docker_hash = _check_artifact("build/Dockerfile")
    c_meta_exists, c_meta_hash = _check_artifact("scan-metadata.json")
    controls.append({
        "control_id": "CM-2",
        "control_name": "Baseline Configuration",
        "epyon_layer": "Phase 0 (Container Build & Config Metadata)",
        "primary_artifact_path": "build/Dockerfile" if c_docker_exists else "scan-metadata.json",
        "format": "Container Instructions / JSON",
        "status": "captured" if (c_docker_exists or c_meta_exists) else "not_captured",
        "sha256_hash": c_docker_hash or c_meta_hash or "N/A",
        "summary": "Dockerfile instructions & target scan metadata"
    })

    # CM-6 Configuration Settings
    c_checkov_exists, c_checkov_hash = _check_artifact("checkov/checkov-results.json")
    c_inf_exists, c_inf_hash = _check_artifact("inference-security/inference-security-results.json")
    controls.append({
        "control_id": "CM-6",
        "control_name": "Configuration Settings",
        "epyon_layer": "Layer 13 (Checkov IaC) & Layer 23 (Inference Security)",
        "primary_artifact_path": "checkov/checkov-results.json" if c_checkov_exists else "inference-security/inference-security-results.json",
        "format": "IaC / Container Security JSON",
        "status": "captured" if (c_checkov_exists or c_inf_exists) else "not_captured",
        "sha256_hash": c_checkov_hash or c_inf_hash or "N/A",
        "summary": "Infrastructure & container security misconfigurations"
    })

    # CM-8 Information System Component Inventory
    c_sbom_exists, c_sbom_hash = _check_artifact("sbom/filesystem.cyclonedx.json")
    if not c_sbom_exists:
        c_sbom_exists, c_sbom_hash = _check_artifact("sbom/filesystem.json")
    controls.append({
        "control_id": "CM-8",
        "control_name": "Information System Component Inventory",
        "epyon_layer": "Layer 1 (Syft SBOM Generation)",
        "primary_artifact_path": "sbom/filesystem.cyclonedx.json" if (scan_dir / "sbom/filesystem.cyclonedx.json").exists() else "sbom/filesystem.json",
        "format": "CycloneDX / SPDX JSON",
        "status": "captured" if c_sbom_exists else "not_captured",
        "sha256_hash": c_sbom_hash or "N/A",
        "summary": "Software Bill of Materials (packages, versions, purls)"
    })

    # SI-2 Flaw Remediation / Vulnerability Management
    c_grype_exists, c_grype_hash = _check_artifact("grype/grype-sbom-results.json")
    # Trivy writes per-scan-type files (trivy-filesystem-results.json,
    # trivy-config-results.json, trivy-base-results.json) — it never writes
    # a bare "trivy-results.json", so checking that name always missed real
    # Trivy evidence.
    c_trivy_exists, c_trivy_hash = _check_artifact("trivy/trivy-filesystem-results.json")
    if not c_trivy_exists:
        c_trivy_exists, c_trivy_hash = _check_artifact("trivy/trivy-config-results.json")
    c_summary_exists, c_summary_hash = _check_artifact("security-findings-summary.json")
    controls.append({
        "control_id": "SI-2",
        "control_name": "Flaw Remediation & Vulnerability Scanning",
        "epyon_layer": "Layer 15 (Trivy), Layer 2 (Grype), Layer 3 (pip-audit)",
        "primary_artifact_path": "security-findings-summary.json" if c_summary_exists else "grype/grype-sbom-results.json",
        "format": "Deduplicated Vulnerability JSON",
        "status": "captured" if (c_grype_exists or c_trivy_exists or c_summary_exists) else "not_captured",
        "sha256_hash": c_summary_hash or c_grype_hash or c_trivy_hash or "N/A",
        "summary": "Deduplicated CVE vulnerability findings & severity counts"
    })

    # SI-3 Malicious Code Protection
    c_clam_exists, c_clam_hash = _check_artifact("clamav/clamav-results.json")
    c_pickle_exists, c_pickle_hash = _check_artifact("picklescan-results.json")
    controls.append({
        "control_id": "SI-3",
        "control_name": "Malicious Code Protection",
        "epyon_layer": "Layer 11 (ClamAV) & Layer 20 (Picklescan Model Scanner)",
        "primary_artifact_path": "clamav/clamav-results.json" if c_clam_exists else "picklescan-results.json",
        "format": "Malware & Serialized Code Audit JSON",
        "status": "captured" if (c_clam_exists or c_pickle_exists) else "not_captured",
        "sha256_hash": c_clam_hash or c_pickle_hash or "N/A",
        "summary": "Antivirus malware scans & deserialization safety analysis"
    })

    # SI-7 Software, Firmware, and Information Integrity
    c_man_exists, c_man_hash = _check_artifact("scan-manifest.json")
    c_prov_exists, c_prov_hash = _check_artifact("provenance.jsonl")
    c_sig_exists, c_sig_hash = _check_artifact("image.sig")
    controls.append({
        "control_id": "SI-7",
        "control_name": "Software & Information Integrity",
        "epyon_layer": "Cryptographic Scan Manifest, SLSA Provenance & Cosign",
        "primary_artifact_path": "scan-manifest.json",
        "format": "SHA-256 Manifest / SLSA v1.0 / Cosign Signature",
        "status": "captured" if c_man_exists else "not_captured",
        "sha256_hash": c_man_hash or "N/A",
        "summary": "Cryptographic scan manifest, SLSA provenance & image signatures"
    })

    # CA-2 / CA-7 Security Control Assessments & Continuous Monitoring
    stig_files = list(scan_dir.glob("stig-results-*.json"))
    c_stig_exists = len(stig_files) > 0
    c_stig_path = stig_files[0].relative_to(scan_dir).as_posix() if c_stig_exists else "stig-results-app.json"
    c_stig_hash = _get_hash(c_stig_path) if c_stig_exists else None
    controls.append({
        "control_id": "CA-2",
        "control_name": "Security Control Assessments & STIG Compliance",
        "epyon_layer": "Layer 26 (DISA STIG Compliance Engine)",
        "primary_artifact_path": c_stig_path,
        "format": "DISA STIG JSON / CKLB Checklist / Markdown",
        "status": "captured" if c_stig_exists else "not_captured",
        "sha256_hash": c_stig_hash or "N/A",
        "summary": "AI-evaluated STIG controls & evidence timeline"
    })

    # IA-2 / IA-5 Identification, Authentication & Secrets
    # Real filename is prefixed with the tool name (trufflehog-filesystem-
    # results.json), not the bare scan-type name — checking the wrong path
    # always missed real TruffleHog evidence.
    c_truffle_exists, c_truffle_hash = _check_artifact("trufflehog/trufflehog-filesystem-results.json")
    controls.append({
        "control_id": "IA-5",
        "control_name": "Authenticator & Secret Management",
        "epyon_layer": "Layer 8 (TruffleHog Secret Detection)",
        "primary_artifact_path": "trufflehog/trufflehog-filesystem-results.json",
        "format": "High-Entropy Key & Credential JSON",
        "status": "captured" if c_truffle_exists else "not_captured",
        "sha256_hash": c_truffle_hash or "N/A",
        "summary": "High-entropy secrets, API keys, and credential scans"
    })

    # SA-11 / PL-2 Developer Security Testing & Risk Acceptance
    c_supp_exists, c_supp_hash = _check_artifact("suppressed-findings.md")
    controls.append({
        "control_id": "SA-11",
        "control_name": "Developer Security Testing & Risk Acceptance",
        "epyon_layer": "Suppression Engine & Severity Gate Audit",
        "primary_artifact_path": "suppressed-findings.md",
        "format": "Auditor Justification & Expiration Markdown Log",
        "status": "captured" if c_supp_exists else "not_captured",
        "sha256_hash": c_supp_hash or "N/A",
        "summary": "Documented risk acceptances, approvals, and expiration dates"
    })

    # RA-3 / RA-5 Risk Assessment & Vulnerability Monitoring
    c_trl_exists, c_trl_hash = _check_artifact("trl-assessment.json")
    controls.append({
        "control_id": "RA-3",
        "control_name": "Risk Assessment & Security Score Card",
        "epyon_layer": "Security Score Card (TRL Assessment)",
        "primary_artifact_path": "trl-assessment.json",
        "format": "Weighted TRL 1–9 Score JSON",
        "status": "captured" if c_trl_exists else "not_captured",
        "sha256_hash": c_trl_hash or "N/A",
        "summary": "6-dimensional weighted security posture score & TRL mapping"
    })

    return {
        "scan_id": scan_id,
        "timestamp": manifest_data.get("generated_at") or "",
        "manifest_version": manifest_data.get("manifest_version", "1.0"),
        "controls": controls
    }


def generate_ssp_evidence_markdown(matrix_data: dict) -> str:
    """Generate a clean Markdown table mapping NIST SP 800-53 controls to artifact paths for SSP/ATO docs."""
    scan_id = matrix_data.get("scan_id", "scan")
    timestamp = matrix_data.get("timestamp", "")
    controls = matrix_data.get("controls", [])

    md = []
    md.append(f"# System Security Plan (SSP) & ATO Control Evidence Matrix")
    md.append(f"**Scan ID:** `{scan_id}`  |  **Generated:** `{timestamp}`  |  **Orchestrator:** Epyon Security Platform\n")
    md.append("This document maps NIST SP 800-53 / FedRAMP security controls to cryptographic evidence artifacts generated by Epyon for ATO/cATO submissions.\n")
    md.append("| NIST 800-53 Control | Control Name | Epyon Security Layer | Primary Evidence Artifact Path | Pipeline Status | SHA-256 Digest |")
    md.append("|---------------------|--------------|----------------------|--------------------------------|-----------------|----------------|")

    for c in controls:
        status_str = "✅ Captured" if c["status"] == "captured" else "⚠️ Missing Evidence"
        hash_str = f"`{c['sha256_hash'][:16]}...`" if c["sha256_hash"] and c["sha256_hash"] != "N/A" else "N/A"
        md.append(f"| **{c['control_id']}** | {c['control_name']} | {c['epyon_layer']} | `{c['primary_artifact_path']}` | {status_str} | {hash_str} |")

    md.append("\n## Artifact Path Integrity Reference\n")
    for c in controls:
        md.append(f"### {c['control_id']}: {c['control_name']}")
        md.append(f"- **Epyon Layer:** {c['epyon_layer']}")
        md.append(f"- **Primary Artifact:** `{c['primary_artifact_path']}`")
        md.append(f"- **Format / Spec:** {c['format']}")
        md.append(f"- **Cryptographic SHA-256 Hash:** `{c['sha256_hash']}`")
        md.append(f"- **Evidence Summary:** {c['summary']}\n")

    return "\n".join(md)


def _autofix_ignore_yaml_indentation(text: str) -> tuple[str, list[str]]:
    """Best-effort repair for the most common hand-edit mistake in .epyon-ignore.yml:
    pasting a new '- type: ...' entry under 'ignores:' at a different indentation
    level than its sibling entries. YAML requires every item in a block sequence to
    share one indentation level, so a single mismatched entry breaks parsing of the
    *entire* list — not just the new entry — which would otherwise silently drop
    every suppression rule from the dashboard (not just the newly added one).

    Mirrors scripts/shell/parse-epyon-ignore.sh's autofix_sequence_indentation() —
    keep the two in sync; a test in tests/python/test_suppression_parity.py checks
    this.

    Returns (possibly-repaired text, human-readable notes about what was changed).
    """
    from collections import Counter

    lines = text.splitlines()
    key_re = re.compile(r"^(\s*)ignores:\s*$")
    marker_re = re.compile(r"^(\s*)-\s")

    in_block = False
    ignores_key_indent = 0
    block_start = None
    block_end = len(lines)
    marker_indents: list[int] = []
    for i, line in enumerate(lines):
        if not in_block:
            m = key_re.match(line)
            if m:
                in_block = True
                ignores_key_indent = len(m.group(1))
                block_start = i + 1
            continue
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        m = marker_re.match(line)
        if m:
            marker_indents.append(len(m.group(1)))
            continue
        if indent <= ignores_key_indent:
            block_end = i
            break

    if block_start is None or not marker_indents:
        return text, []

    base_indent = Counter(marker_indents).most_common(1)[0][0]

    fixed = list(lines)
    notes: list[str] = []
    current_delta = 0
    for i in range(block_start, block_end):
        line = lines[i]
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#"):
            continue
        m = marker_re.match(line)
        if m:
            marker_indent = len(m.group(1))
            current_delta = base_indent - marker_indent
            if current_delta != 0:
                notes.append(
                    f"line {i + 1}: entry indentation ({marker_indent} space(s)) does "
                    f"not match the other entries under 'ignores:' ({base_indent} "
                    f"space(s)) — normalized for this run only so the file still "
                    f"parses; please fix the indentation in the file itself so every "
                    f"entry is consistent."
                )
        if current_delta > 0:
            fixed[i] = (" " * current_delta) + line
        elif current_delta < 0:
            strip_n = -current_delta
            if line[:strip_n].strip() == "":
                fixed[i] = line[strip_n:]

    return "\n".join(fixed) + ("\n" if text.endswith("\n") else ""), notes


def parse_suppressed_findings(scan_dir: Path) -> list[dict]:
    """Parse suppressed-findings.md and/or .epyon-ignore.yml into structured suppression records."""
    results = []
    seen: set[tuple] = set()

    # Rule types actually understood by _is_finding_suppressed(). A tool name
    # used as the `type` itself (e.g. "type: anchore" instead of the correct
    # "type: tool, value: anchore") is a common mistake and would otherwise
    # silently produce a rule that never matches anything.
    _KNOWN_TYPES = {
        "cve", "ghsa", "vulnerability", "package", "path", "file", "tool",
        "secret-detector", "secret", "detector", "secret-pattern",
    }
    _KNOWN_TOOL_NAMES = {
        "grype", "trivy", "trufflehog", "checkov", "clamav", "anchore",
        "xeol", "pip-audit", "safety", "sonarqube", "npm-audit", "semgrep",
    }

    # 1. Parse suppressed-findings.md if present
    md_file = scan_dir / "suppressed-findings.md"
    if md_file.exists():
        text = md_file.read_text(encoding="utf-8", errors="replace")
        blocks = re.split(r"^## Suppressed:", text, flags=re.MULTILINE)
        # bash's filter-ignored-findings.sh logs path/cve suppressions as
        # "<matched finding> (matched: <original rule pattern>)". The rule pattern
        # (often containing a glob like "foo/*") is what _is_finding_suppressed()
        # needs to re-match future findings — the matched-finding text itself is a
        # one-off value and will never match anything else.
        matched_pattern_re = re.compile(r"^(.*?)\s*\(matched:\s*(.+?)\)\s*$")

        for block in blocks[1:]:  # skip preamble
            lines = block.strip().splitlines()
            record: dict = {"value": lines[0].strip() if lines else ""}
            for line in lines[1:]:
                m = re.match(r"-\s+\*\*(.+?)\*\*:\s*(.*)", line)
                if m:
                    key = m.group(1).strip().lower().replace(" ", "_")
                    record[key] = m.group(2).strip()

            value = record.get("value", "")
            m = matched_pattern_re.match(value)
            if m:
                record["value"] = m.group(2).strip()

            dedup_key = (record.get("type", "").lower(), record.get("value", "").lower())
            if dedup_key not in seen:
                seen.add(dedup_key)
                results.append(record)

    # 2. Also check this scan's own ignore rules. Only files that belong to the
    # scan are read: never a parent directory (that is Epyon's own repo root)
    # and never the shared /tmp cache, which holds whichever scan ran last.
    from datetime import datetime
    ignore_files = [
        scan_dir / ".epyon-ignore.yml",
        scan_dir / "ignore-rules.json",
    ]
    # Default test-path rules: tests/fixtures are never counted (a repo opts in with include_tests: true).
    default_rules = _default_test_path_rules(scan_dir)
    if default_rules:
        for rule in default_rules:
            dedup_key = ("path", rule["value"].lower())
            if dedup_key not in seen:
                seen.add(dedup_key)
                results.append({**rule, "expires": "", "paths": [], "default": True})

    for yml_file in ignore_files:
        if yml_file.exists():
            try:
                if yml_file.suffix == ".json":
                    data = json.loads(yml_file.read_text(encoding="utf-8"))
                    ignores = data.get("ignores", [])
                else:
                    import yaml
                    raw_yaml = yml_file.read_text(encoding="utf-8")
                    try:
                        data = yaml.safe_load(raw_yaml) or {}
                    except yaml.YAMLError:
                        fixed_yaml, autofix_notes = _autofix_ignore_yaml_indentation(raw_yaml)
                        if not autofix_notes:
                            raise
                        data = yaml.safe_load(fixed_yaml) or {}
                        for note in autofix_notes:
                            print(f"⚠️  {yml_file}: {note}")
                    ignores = data.get("ignores", [])

                current_date = datetime.now()
                for rule in ignores:
                    t = (rule.get("type") or "").strip().lower()
                    v = (rule.get("value") or "").strip()
                    if not v:
                        continue

                    if t in _KNOWN_TOOL_NAMES and t not in _KNOWN_TYPES:
                        # Normalize "type: anchore" -> type: tool, value: anchore
                        v = t
                        t = "tool"

                    # Check expiration
                    expires_str = rule.get("expires") or ""
                    is_expired = rule.get("expired", False)
                    if expires_str and not is_expired:
                        try:
                            exp_dt = datetime.strptime(str(expires_str).strip(), "%Y-%m-%d")
                            if current_date > exp_dt:
                                is_expired = True
                        except Exception:
                            pass

                    if is_expired:
                        continue

                    dedup_key = (t, v.lower())
                    if dedup_key not in seen:
                        seen.add(dedup_key)
                        results.append({
                            "type": t,
                            "value": v,
                            "reason": rule.get("reason", ""),
                            "approved_by": rule.get("approved_by", ""),
                            "expires": str(expires_str),
                            "paths": rule.get("paths", [])
                        })
            except Exception:
                pass

    return results


def _default_test_path_rules(scan_dir: Path) -> list[dict]:
    """Default test-path ignore rules, unless the scan's rule snapshot says the repo opted in."""
    try:
        import sys as _sys
        shell_dir = str(Path(__file__).resolve().parents[2] / "scripts" / "shell")
        if shell_dir not in _sys.path:
            _sys.path.insert(0, shell_dir)
        import epyon_test_paths
    except Exception:
        return []
    if epyon_test_paths.include_tests(scan_dir / ".epyon-ignore.yml"):
        return []
    try:
        snap = json.loads((scan_dir / "ignore-rules.json").read_text(encoding="utf-8"))
        if snap.get("include_tests") is True:
            return []
    except Exception:
        pass
    return epyon_test_paths.default_ignore_rules()


def _is_finding_suppressed(finding: dict, suppressions: list[dict]) -> bool:
    """Check if a finding matches any suppression rule.
    
    Matching logic:
    - tool: matches finding["tool"]
    - cve / ghsa / vulnerability: matches finding["id"]
    - package: matches finding["package"]@finding["version"] or finding["package"]
    - path / file: matches finding["file"] or finding["target"]
    - secret-detector / secret: matches TruffleHog detector ID
    - iac: matches Checkov check ID
    """
    if not suppressions:
        return False

    import fnmatch

    finding_id = (finding.get("id") or "").strip().lower()
    finding_tool = (finding.get("tool") or "").strip().lower()
    pkg_name = (finding.get("package") or "").strip().lower()
    pkg_ver = (finding.get("version") or "").strip().lower()
    file_path = (finding.get("file") or finding.get("target") or "").strip()
    package_path = (finding.get("package_path") or "").strip()

    for suppression in suppressions:
        supp_type = (suppression.get("type") or "").strip().lower()
        supp_value = (suppression.get("value") or "").strip().lower()

        if not supp_value:
            continue

        # 1. Tool-level suppression
        if supp_type == "tool":
            if supp_value in ("*", finding_tool):
                return True
            continue

        # 2. Package suppression (e.g., netty-handler@4.1.136.Final or netty-handler)
        if supp_type == "package":
            if "@" in supp_value:
                supp_pkg, supp_ver = supp_value.split("@", 1)
                if pkg_name == supp_pkg and (not supp_ver or pkg_ver == supp_ver):
                    return True
            else:
                if pkg_name == supp_value:
                    return True
            continue

        # 3. Path / File suppression (glob matching)
        if supp_type in ("path", "file"):
            clean_path = file_path.replace("/workspace/", "").lstrip("/")
            # Rule values are often written with a leading "/" to mean
            # "relative to the repo root" (e.g. "/tests/fixtures/pom.xml"),
            # but tool-reported paths (Grype/Syft locations, etc.) are
            # almost always relative with no leading slash. Normalize the
            # rule value the same way clean_path is normalized so a leading
            # "/" in the rule doesn't cause an otherwise-correct match to
            # silently fail.
            clean_supp_value = supp_value.replace("/workspace/", "").lstrip("/")
            clean_pkg_path = package_path.replace("/workspace/", "").lstrip("/")
            if package_path and (
                fnmatch.fnmatch(clean_pkg_path.lower(), clean_supp_value)
                or fnmatch.fnmatch(package_path.lower(), clean_supp_value)
            ):
                return True
            if (
                fnmatch.fnmatch(clean_path.lower(), supp_value)
                or fnmatch.fnmatch(file_path.lower(), supp_value)
                or fnmatch.fnmatch(clean_path.lower(), clean_supp_value)
                or fnmatch.fnmatch(file_path.lower(), clean_supp_value)
            ):
                return True
            continue

        # 4. Secret detector suppression
        if supp_type in ("secret-detector", "secret", "detector"):
            if finding_tool == "trufflehog" and (supp_value in ("*", finding_id)):
                paths = suppression.get("paths") or []
                if paths:
                    clean_path = file_path.replace("/workspace/", "").lstrip("/")
                    if any(fnmatch.fnmatch(clean_path.lower(), p.lower()) for p in paths):
                        return True
                else:
                    return True
            continue

        # 5. Secret pattern suppression — regex against the detector name (mirrors jq `test()` in bash)
        if supp_type == "secret-pattern":
            if finding_tool == "trufflehog" and finding_id:
                try:
                    if re.search(supp_value, finding_id, re.IGNORECASE):
                        return True
                except re.error:
                    pass
            continue

        # 6. CVE / GHSA / Vulnerability ID suppression
        if supp_type in ("cve", "vulnerability", "ghsa") or not supp_type:
            if supp_value in ("*", finding_id):
                return True
            if "*" in supp_value:
                pattern = supp_value.replace("*", ".*").replace("?", ".")
                try:
                    if re.match(f"^{pattern}$", finding_id):
                        return True
                except re.error:
                    pass
            continue

        # 7. Fallback matching against package name or package@version
        if supp_value in (pkg_name, f"{pkg_name}@{pkg_ver}"):
            return True

    return False


def _filter_suppressed_findings(findings_dict: dict, suppressions: list[dict]) -> dict:
    """Mark suppressed findings and update summary counts.
    
    Instead of removing suppressed findings, this function marks them with
    suppressed=True and updates the summary to show both total and suppressed counts.
    
    Args:
        findings_dict: Dict with critical_findings, high_findings, etc.
        suppressions: List of suppression records from parse_suppressed_findings()
    
    Returns:
        Updated findings dict with suppressed flags and summary counts
    """
    if not suppressions:
        return findings_dict
    
    result = findings_dict.copy()
    suppressed_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    
    for sev in ("critical", "high", "medium", "low"):
        key = f"{sev}_findings"
        findings = result.get(key, [])
        
        # Mark suppressed findings
        for finding in findings:
            if _is_finding_suppressed(finding, suppressions):
                finding["suppressed"] = True
                suppressed_counts[sev] += 1
            else:
                finding["suppressed"] = False
    
    # Update summary to include suppressed counts.
    # total_<sev> reflects only ACTIVE (non-suppressed) findings, since this is what
    # drives the top-level severity summary cards; suppressed findings remain visible
    # in the per-section finding lists (marked suppressed=True) but must not inflate
    # the headline counts.
    if "summary" not in result:
        result["summary"] = {}
    
    result["summary"].update({
        "total_critical": len(result.get("critical_findings", [])) - suppressed_counts["critical"],
        "total_high":     len(result.get("high_findings", []))     - suppressed_counts["high"],
        "total_medium":   len(result.get("medium_findings", []))   - suppressed_counts["medium"],
        "total_low":      len(result.get("low_findings", []))      - suppressed_counts["low"],
        "suppressed_critical": suppressed_counts["critical"],
        "suppressed_high":     suppressed_counts["high"],
        "suppressed_medium":   suppressed_counts["medium"],
        "suppressed_low":      suppressed_counts["low"],
        "total_suppressed":    sum(suppressed_counts.values()),
    })
    
    return result


# ── Aggregate ─────────────────────────────────────────────────

def load_sbom_packages(scan_dir: Path, limit: int | None = 2000) -> dict:
    """Read SBOM package data from syft-json (filesystem.json), falling back to
    CycloneDX only if syft-json is absent. Returns total count, type breakdown,
    and the package list (capped at 2000 for API response size)."""
    sbom_dir = scan_dir / "sbom"
    if not sbom_dir.is_dir():
        return {"total": 0, "by_type": {}, "packages": []}

    best_file: Path | None = None
    best_count = 0
    fmt = ""

    # Prefer syft-json (ecosystem types like npm/python/terraform are preserved)
    for f in sbom_dir.glob("*.json"):
        if "cyclonedx" in f.name or "summary" in f.name:
            continue
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        count = len(data.get("artifacts") or [])
        if count > best_count:
            best_count = count
            best_file = f
            fmt = "syft"

    # Fall back to CycloneDX if no syft-json found
    if best_count == 0:
        for f in sbom_dir.glob("*.cyclonedx.json"):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            count = len(data.get("components") or [])
            if count > best_count:
                best_count = count
                best_file = f
                fmt = "cyclonedx"

    if best_file is None or best_count == 0:
        return {"total": 0, "by_type": {}, "packages": []}

    data = json.loads(best_file.read_text(encoding="utf-8"))

    if fmt == "syft":
        artifacts = data.get("artifacts") or []
        # Scan root reported by syft — used to resolve ambiguous paths
        _scan_root = ((data.get("source") or {}).get("metadata") or {}).get("path", "")

        def _real_path(raw: str) -> str:
            """Map synthetic temp filenames back to the original source files."""
            import re as _re, os as _os
            if raw.endswith("requirements-conda-env.txt"):
                d = _os.path.dirname(raw)
                for ext in ("environment.yaml", "environment.yml"):
                    candidate = _os.path.join(d, ext)
                    if _os.path.isfile(candidate):
                        return candidate
                return _os.path.join(d, "environment.yaml")  # fallback label
            p = _re.sub(r"requirements-pyproject\.txt$", "pyproject.toml", raw)
            if p != raw:
                return p
            # Syft normalises requirements.lock (pip format) paths to
            # requirements.txt.  If the scan root is still accessible and no
            # real requirements.txt exists there, map to requirements.lock.
            if raw.endswith("requirements.txt") and _scan_root:
                abs_txt = _os.path.join(_scan_root, raw.lstrip("/"))
                if not _os.path.isfile(abs_txt):
                    lock_candidate = abs_txt[:-len("requirements.txt")] + "requirements.lock"
                    if _os.path.isfile(lock_candidate):
                        return raw[:-len("requirements.txt")] + "requirements.lock"
            return raw

        packages = [
            {
                "name":     a.get("name", ""),
                "version":  a.get("version", ""),
                "type":     a.get("type", "unknown"),
                "language": a.get("language", ""),
                "purl":     a.get("purl", ""),
                "path":     _real_path((a.get("locations") or [{}])[0].get("path") or ""),
                "licenses": [
                    (lic.get("value") or lic.get("spdxExpression") or "")
                    for lic in (a.get("licenses") or [])
                    if isinstance(lic, dict)
                ],
            }
            for a in artifacts
        ]
    else:
        components = [c for c in (data.get("components") or []) if c.get("type") != "file"]
        packages = [
            {
                "name":     c.get("name", ""),
                "version":  c.get("version", ""),
                "type":     c.get("type", "library"),
                "language": "",
                "purl":     c.get("purl", ""),
                "path":     "",
                "licenses": [
                    (lic.get("license", {}).get("id") or lic.get("license", {}).get("name") or "")
                    for lic in (c.get("licenses") or [])
                    if isinstance(lic, dict)
                ],
            }
            for c in components
        ]

    by_type: dict[str, int] = {}
    for p in packages:
        by_type[p["type"]] = by_type.get(p["type"], 0) + 1

    packages.sort(key=lambda p: p["name"].lower())

    return {
        "total":    len(packages),
        "by_type":  by_type,
        "packages": packages if limit is None else packages[:limit],
    }


def parse_scan_findings(scan_dir: Path) -> dict:
    """Parse security findings for vulnerability management and Jira sync.
    
    NOTE: ML/AI security findings (layers 12, 20, 22, 23, 24) are intentionally
    excluded from this function. They are parsed separately and displayed in the
    ML/AI Security card, and are NOT synced to Jira as vulnerability findings.
    
    NOTE: Infrastructure misconfiguration and secret detection findings (Layer 13: Checkov,
    Layer 8: TruffleHog) are excluded from this function. They are parsed separately via
    parse_misconfiguration_findings() and displayed in the Misconfigurations card.
    """
    all_findings = (
        parse_trivy_dir(scan_dir)
        + parse_grype_dir(scan_dir)
        + parse_anchore_dir(scan_dir)
        + parse_pip_audit_dir(scan_dir)
        + parse_safety_dir(scan_dir)
        + parse_npm_audit_dir(scan_dir)
        + parse_semgrep_dir(scan_dir)
        # TruffleHog and Checkov excluded - see parse_misconfiguration_findings() below
        + parse_clamav_dir(scan_dir)
        + parse_xeol_dir(scan_dir)
        + parse_sonarqube_dir(scan_dir)
        # ML/AI security findings excluded - see parse_ml_findings() above
    )

    by_tool = set(f["tool"] for f in all_findings)
    by_sev: dict[str, list] = {"critical": [], "high": [], "medium": [], "low": []}
    for f in all_findings:
        s = f["severity"] if f["severity"] != "unknown" else "low"
        by_sev.setdefault(s, []).append(f)

    findings_dict = {
        "summary": {
            "total_critical": len(by_sev["critical"]),
            "total_high":     len(by_sev["high"]),
            "total_medium":   len(by_sev["medium"]),
            "total_low":      len(by_sev["low"]),
            "tools_analyzed": sorted(by_tool),
        },
        "critical_findings": by_sev["critical"],
        "high_findings":     by_sev["high"],
        "medium_findings":   by_sev["medium"],
        "low_findings":      by_sev["low"],
    }
    
    # Filter out suppressed findings
    suppressions = parse_suppressed_findings(scan_dir)
    if suppressions:
        findings_dict = _filter_suppressed_findings(findings_dict, suppressions)
    
    return findings_dict


def parse_ml_findings(scan_dir: Path) -> dict:
    """Parse ML/AI security findings separately from vulnerability findings.
    
    These findings are displayed in the ML/AI Security card and are NOT
    synced to Jira as vulnerability findings. They represent ML-specific
    security concerns like malicious model code, supply chain attacks,
    container misconfigurations, and runtime behavioral issues.
    
    Returns:
        dict with ML findings categorized by severity and tool
    """
    all_ml_findings = (
        parse_mobile_code_dir(scan_dir)
        + parse_picklescan_dir(scan_dir)
        + parse_model_provenance_dir(scan_dir)
        + parse_inference_security_dir(scan_dir)
        + parse_ml_runtime_dir(scan_dir)
    )
    
    by_tool = set(f["tool"] for f in all_ml_findings)
    by_sev: dict[str, list] = {"critical": [], "high": [], "medium": [], "low": []}
    for f in all_ml_findings:
        s = f["severity"] if f["severity"] != "unknown" else "low"
        by_sev.setdefault(s, []).append(f)
    
    return {
        "summary": {
            "total_critical": len(by_sev["critical"]),
            "total_high":     len(by_sev["high"]),
            "total_medium":   len(by_sev["medium"]),
            "total_low":      len(by_sev["low"]),
            "tools_analyzed": sorted(by_tool),
        },
        "critical_findings": by_sev["critical"],
        "high_findings":     by_sev["high"],
        "medium_findings":   by_sev["medium"],
        "low_findings":      by_sev["low"],
    }


def parse_compromised_source_dir(scan_dir: Path) -> list[dict]:
    """Parse Layer 7 - Compromised Source / Supply Chain Incident Detection.

    Returns normalized findings list from compromised-source-results.json.
    Flags references to artifact-repository hosts with disclosed compromises
    (configuration/compromised-sources.json), rated by confidence based on
    whether the reference was last modified inside the confirmed incident window.
    """
    result_file = scan_dir / "compromised-source" / "compromised-source-results.json"
    if not result_file.exists():
        return []
    raw = _read_json(result_file)
    if not raw or not isinstance(raw, dict):
        return []

    findings = []
    for finding in raw.get("findings", []):
        location = finding.get("file", "")
        if finding.get("line"):
            location = f"{location}#L{finding['line']}"
        findings.append({
            "tool": "CompromisedSourceCheck",
            "id": finding.get("incident_id", "unknown"),
            "severity": norm_sev(finding.get("severity")),
            "package": finding.get("host", ""),
            "version": "",
            "fixed_version": "",
            "title": f"Reference to compromised source: {finding.get('host', '')}",
            "description": finding.get("description", ""),
            "target": finding.get("file", ""),
            "location": location,
            "confidence": finding.get("confidence", "medium"),
            "cve": finding.get("cve"),
            "advisory_url": finding.get("advisory_url"),
            "attack_path": finding.get("attack_path"),
            "controls": finding.get("controls", []),
            "remediation": finding.get("remediation", []),
            "references": [finding["advisory_url"]] if finding.get("advisory_url") else [],
        })
    return findings


def parse_misconfiguration_findings(scan_dir: Path) -> dict:
    """Parse infrastructure, configuration misconfigurations, and secrets separately from vulnerability findings.
    
    These findings are displayed in the Misconfigurations card and represent
    IaC security issues, secret leaks, container misconfigurations, supply-chain
    source exposures, and policy violations detected by Checkov, TruffleHog,
    CompromisedSourceCheck, and similar tools. They are NOT treated as CVE vulnerabilities.
    
    Returns:
        dict with misconfiguration findings categorized by severity and tool
    """
    all_misconfig_findings = (
        parse_checkov_dir(scan_dir)
        + parse_trufflehog_dir(scan_dir)
        + parse_compromised_source_dir(scan_dir)
    )
    
    by_tool = set(f["tool"] for f in all_misconfig_findings)
    by_sev: dict[str, list] = {"critical": [], "high": [], "medium": [], "low": []}
    for f in all_misconfig_findings:
        s = f["severity"] if f["severity"] != "unknown" else "low"
        by_sev.setdefault(s, []).append(f)

    findings_dict = {
        "summary": {
            "total_critical": len(by_sev["critical"]),
            "total_high":     len(by_sev["high"]),
            "total_medium":   len(by_sev["medium"]),
            "total_low":      len(by_sev["low"]),
            "tools_analyzed": sorted(by_tool),
        },
        "critical_findings": by_sev["critical"],
        "high_findings":     by_sev["high"],
        "medium_findings":   by_sev["medium"],
        "low_findings":      by_sev["low"],
    }

    # Filter out suppressed findings (mirrors parse_scan_findings() /
    # load_enriched_findings()). Without this, a Checkov/TruffleHog finding
    # suppressed via .epyon-ignore.yml still counted toward misconfig_critical/
    # misconfig_high, which feeds compute_gate_status() — causing the overall
    # scan verdict to FAIL even when every Critical/High finding was suppressed.
    suppressions = parse_suppressed_findings(scan_dir)
    if suppressions:
        findings_dict = _filter_suppressed_findings(findings_dict, suppressions)

    return findings_dict


def parse_sonarqube_dir(scan_dir: Path) -> list[dict]:
    """Layer 10 — SonarQube / SonarCloud code quality issues.

    Reads ``scan_dir/sonar/sonar-issues.json`` produced by run-sonar-analysis.sh.
    The file is either the raw SonarQube API response
    ``{issues: [{key, rule, severity, component, line, message, ...}]}``
    or a plain list of the same objects.
    """
    issues_file = scan_dir / "sonar" / "sonar-issues.json"
    if not issues_file.exists():
        return []
    try:
        raw = json.loads(issues_file.read_text())
        if isinstance(raw, dict):
            issues = raw.get("issues", [])
        elif isinstance(raw, list):
            issues = raw
        else:
            return []
    except Exception:
        return []

    _sonar_sev_map = {
        "BLOCKER":  "critical",
        "CRITICAL": "critical",
        "MAJOR":    "high",
        "MINOR":    "medium",
        "INFO":     "low",
    }

    findings: list[dict] = []
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        raw_sev  = (issue.get("severity") or "").upper()
        severity = _sonar_sev_map.get(raw_sev, "low")
        component = issue.get("component") or issue.get("path") or ""
        line      = issue.get("line") or issue.get("textRange", {}).get("startLine")
        location  = f"{component}:{line}" if line else component
        
        # Build GitHub-style location anchor if line number is available
        github_location = component
        if component and line:
            github_location = f"{component}#L{line}"
        
        rule      = issue.get("rule") or issue.get("ruleId") or "—"
        message   = issue.get("message") or issue.get("primaryMessage") or rule
        findings.append({
            "tool":     "SonarQube",
            "type":     "code_quality",
            "severity": severity,
            "id":       rule,
            "title":    message[:200],
            "package":  "",
            "version":  "",
            "fixed_version": "",
            "target":   location[:200],
            "location": github_location[:200],
            "line":     line,
            "references": [],
        })
    return findings


def load_enriched_findings(scan_dir: Path) -> dict | None:
    """Return findings from ``security-findings-summary.json`` (enriched with CISA KEV / NVD data).

    Field names are normalised to match the web format used by the SPA:
      vulnerability_id  → id
      package_name      → package
      package_version   → version
      fix_versions[0]   → fixed_version
    CISA KEV, nvd_url, nvd_cvss_v3_score, nvd_cvss_v3_severity are preserved.
    cvss_score/cvss_vector unify the NVD-enriched and tool-reported CVSS data
    (NVD preferred when present) for display in Jira tickets and the UI.
    
    NOTE: Checkov findings are filtered out and handled separately via parse_misconfiguration_findings().
    Returns None when the file is absent or cannot be parsed.
    """
    summary_file = scan_dir / "security-findings-summary.json"
    if not summary_file.exists():
        return None
    try:
        raw = json.loads(summary_file.read_text())
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None

    def _norm(findings: list) -> list:
        out = []
        for f in (findings or []):
            if not isinstance(f, dict):
                continue
            # Skip Checkov and TruffleHog findings - they belong in misconfigurations, not vulnerabilities
            tool_name = (f.get("tool") or "").lower()
            if tool_name in ("checkov", "trufflehog"):
                continue
            fix_versions = f.get("fix_versions") or []
            out.append({
                "tool":              f.get("tool", ""),
                "type":              f.get("type", ""),
                "severity":          (f.get("severity") or "unknown").lower(),
                "id":                f.get("vulnerability_id") or f.get("id") or "—",
                "title":             (f.get("description") or f.get("title") or "")[:200],
                "package":           f.get("package_name") or f.get("package") or "",
                "version":           f.get("package_version") or f.get("version") or "",
                "fixed_version":     fix_versions[0] if fix_versions else f.get("fixed_version", ""),
                # package_path (a dependency's specific source file, e.g. requirements.txt)
                # is more precise than target/container_image (the whole scanned
                # image/container name, e.g. "filesystem") and must be preferred when
                # both are present - otherwise Anchore/Trivy's always-non-empty target
                # wins before package_path is even considered, breaking path-type
                # suppression for dependency findings (see check-severity-gate.sh,
                # which already applies this same precedence for the CLI/CI gate).
                # container_image is kept separate below for the UI's badge display,
                # so this reordering does not affect which container is shown to users.
                "target":            f.get("package_path") or f.get("file_path") or f.get("target") or "",
                "container_image":   f.get("container_image") or "",
                "line":              f.get("line_number") or f.get("line") or "",
                "references":        f.get("nvd_references") or f.get("references") or [],
                # Enrichment fields
                "cisa_kev":          bool(f.get("cisa_kev", False)),
                "nvd_url":           f.get("nvd_url") or "",
                "nvd_cvss_v3_score": f.get("nvd_cvss_v3_score"),
                "nvd_cvss_v3_severity": f.get("nvd_cvss_v3_severity") or "",
                # NVD's CVSS vector (post-enrichment) is preferred when present;
                # falls back to the scanner's own tool-reported CVSS (cvss_score/
                # cvss_vector, set in generate-scan-findings-summary.sh) for
                # findings NVD enrichment never covers (e.g. GHSA ids with no
                # matching CVE, or scans run without the enrichment step).
                "cvss_score":        f.get("nvd_cvss_v3_score") if f.get("nvd_cvss_v3_score") is not None else f.get("cvss_score"),
                "cvss_vector":       f.get("nvd_cvss_v3_vector") or f.get("cvss_vector") or "",
            })
        return out

    summary = raw.get("summary") or {}
    enrichment = raw.get("enrichment") or {}
    
    # Normalize and filter findings (Checkov excluded)
    critical = _norm(raw.get("critical_findings", []))
    high = _norm(raw.get("high_findings", []))
    medium = _norm(raw.get("medium_findings", []))
    low = _norm(raw.get("low_findings", []))
    
    # Recalculate counts after filtering
    tools_analyzed = summary.get("tools_analyzed", [])
    # Remove Checkov and TruffleHog from tools list if present
    tools_analyzed = [t for t in tools_analyzed if t.lower() not in ("checkov", "trufflehog")]

    findings_dict = {
        "summary": {
            "total_critical": len(critical),
            "total_high":     len(high),
            "total_medium":   len(medium),
            "total_low":      len(low),
            "tools_analyzed": tools_analyzed,
        },
        "critical_findings": critical,
        "high_findings":     high,
        "medium_findings":   medium,
        "low_findings":      low,
        "enrichment":        enrichment,
    }
    
    # Filter out suppressed findings
    suppressions = parse_suppressed_findings(scan_dir)
    if suppressions:
        findings_dict = _filter_suppressed_findings(findings_dict, suppressions)
    
    return findings_dict


def parse_enrichment_summary(scan_dir: Path) -> dict | None:
    """Return the ``enrichment`` block from ``security-findings-summary.json`` or None."""
    summary_file = scan_dir / "security-findings-summary.json"
    if not summary_file.exists():
        return None
    try:
        raw = json.loads(summary_file.read_text())
        enrichment = raw.get("enrichment") if isinstance(raw, dict) else None
        if enrichment and isinstance(enrichment, dict) and enrichment:
            return enrichment
    except Exception:
        pass
    return None


def load_api_discovery(scan_dir: Path) -> dict | None:
    """Parse API discovery data from a scan directory.
    
    Returns dict with:
    - endpoints: List of discovered API endpoints
    - total: Total count of endpoints
    - by_method: Dict of method counts (GET, POST, etc.)
    - by_framework: Dict of framework counts (FastAPI, Express, etc.)
    - summary: Raw summary dict from the discovery file
    """
    # Try multiple possible locations
    api_locations = [
        scan_dir / "api" / "exports" / f"api-discovery-{scan_dir.name}.json",
        scan_dir / "api" / "api-discovery.json",
        scan_dir / "api-discovery" / "api-inventory.json",
        scan_dir / "api-discovery.json",
    ]
    
    for api_file in api_locations:
        if not api_file.exists():
            continue
        
        try:
            data = json.loads(api_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        
        # Handle different formats
        endpoints = []
        summary = data.get("summary", {})
        
        # Format 1: Direct endpoints array (older format)
        if "endpoints" in data and isinstance(data["endpoints"], list):
            endpoints = data["endpoints"]
        
        # Format 2: discovery_methods.code_routes (current format)
        elif "discovery_methods" in data and "code_routes" in data["discovery_methods"]:
            routes = data["discovery_methods"]["code_routes"]
            for lang in ["python", "nodejs", "java"]:
                lang_routes = routes.get(lang, [])
                if isinstance(lang_routes, list):
                    endpoints.extend(lang_routes)
        
        if not endpoints and not summary:
            continue
        
        # Count by method and framework
        by_method = {}
        by_framework = {}
        for ep in endpoints:
            if isinstance(ep, dict):
                method = ep.get("method", "UNKNOWN")
                by_method[method] = by_method.get(method, 0) + 1
                
                framework = ep.get("framework", "Unknown")
                by_framework[framework] = by_framework.get(framework, 0) + 1
        
        return {
            "endpoints": endpoints,
            "total": len(endpoints),
            "by_method": by_method,
            "by_framework": by_framework,
            "summary": summary,
        }
    
    return None


def load_scan(scan_dir: Path, epyon_root: Path) -> dict:
    scan_id = scan_dir.name
    parsed  = parse_dir_name(scan_id)

    data: dict = {
        "scan_id":       scan_id,
        "target":        parsed["target"],
        "user":          parsed["user"],
        "timestamp":     parsed["timestamp"],
        "scan_type":     "full",
        "critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0,
        "tools_analyzed": [],
        "has_dashboard":  False,
        "dashboard_url":  None,
        "location":       _relative_location(scan_dir, epyon_root),
    }

    meta = _read_json(scan_dir / "scan-metadata.json")
    if meta:
        data["scan_type"]        = meta.get("scan_type", "full")
        data["target"]           = meta.get("target_name") or parsed["target"]
        data["timestamp"]        = meta.get("scan_timestamp") or parsed["timestamp"]
        data["target_directory"] = meta.get("target_directory", "")
        data["source_url"]       = meta.get("source_url", "")
        data["file_statistics"]  = meta.get("file_statistics") or {}
        if meta.get("parent_scan_id"):
            data["parent_scan_id"] = meta["parent_scan_id"]
            data["stig_rerun"]     = meta.get("stig_rerun") or {}
        if meta.get("scan_user"):
            data["user"] = meta["scan_user"]
        if meta.get("layers_requested") is not None:
            # Which numbered layers the scan actually asked for (web UI layer
            # picker selection, or the scan mode's default set) — lets the
            # frontend hide cards for layers that were never requested rather
            # than showing them as empty. Absent entirely for scans predating
            # this field (CLI-triggered, or older web-UI scans); the frontend
            # falls back to its previous "show if any data present" heuristic
            # in that case.
            # Scans recorded before the layer renumbering (no layer_scheme
            # marker) store the old numbers; translate them to the current ones.
            if meta.get("layer_scheme") == LAYER_SCHEME:
                data["layers_requested"] = meta["layers_requested"]
            else:
                data["layers_requested"] = translate_legacy_layers(meta["layers_requested"])

    # Resolve user from scan-manifest.json if still unknown
    if not data["user"]:
        manifest = _read_json(scan_dir / "scan-manifest.json")
        if manifest:
            data["user"] = (manifest.get("scan_metadata") or {}).get("username", "")

    # Infer scan_type from directory contents only when scan-metadata.json did not
    # supply it (meta is falsy or had no scan_type key).
    if not meta or not meta.get("scan_type"):
        # Infer scan_type from other files present in the scan directory
        vuln_dirs = {"grype", "trivy", "checkov", "sbom", "anchore", "xeol"}
        has_vuln = any((scan_dir / d).is_dir() for d in vuln_dirs)
        has_stig = bool(list(scan_dir.glob("stig-results-*.json")))
        if has_stig:
            # STIG-only scans have stig results but typically no vuln tool outputs
            data["scan_type"] = "stig" if not has_vuln else "nightly"
        elif (scan_dir / "picklescan").is_dir() or (scan_dir / "modelcard").is_dir():
            # Could be a local_model scan or a full scan with model weight files present;
            # default to local_model only if no standard vuln tool dirs exist
            all_vuln_dirs = vuln_dirs | {"trufflehog"}
            data["scan_type"] = "full" if any((scan_dir / d).is_dir() for d in all_vuln_dirs) else "local_model"
        else:
            # Check ci-metadata.json: scheduled GitHub Actions runs are nightly scans
            ci_meta_early = _read_json(scan_dir / "ci-metadata.json")
            if ci_meta_early and ci_meta_early.get("event") == "schedule" and has_vuln:
                data["scan_type"] = "nightly"

    # Prefer the pre-built summary file (one small JSON read — cheap).
    # Only fall back to full raw tool-output parsing when the summary is absent
    # (e.g. scan still in-progress or very old scan predating the summary step).
    # NOTE: Summary file counts include suppressed findings, so we must filter.
    summary_file = _read_json(scan_dir / "security-findings-summary.json")
    if summary_file:
        # Load and filter the enriched findings to get accurate counts
        filtered_findings = load_enriched_findings(scan_dir)
        if filtered_findings and filtered_findings.get("summary"):
            s = filtered_findings["summary"]
            data["critical"]       = s.get("total_critical", 0)
            data["high"]           = s.get("total_high", 0)
            data["medium"]         = s.get("total_medium", 0)
            data["low"]            = s.get("total_low", 0)
            data["total"]          = data["critical"] + data["high"] + data["medium"] + data["low"]
            data["tools_analyzed"] = s.get("tools_analyzed", [])
        else:
            # Fallback: use raw summary counts (no filtering applied)
            s = summary_file.get("summary") or summary_file
            data["critical"]       = s.get("total_critical", 0)
            data["high"]           = s.get("total_high", 0)
            data["medium"]         = s.get("total_medium", 0)
            data["low"]            = s.get("total_low", 0)
            data["total"]          = data["critical"] + data["high"] + data["medium"] + data["low"]
            data["tools_analyzed"] = s.get("tools_analyzed", [])
    else:
        raw_findings = parse_scan_findings(scan_dir)
        if raw_findings["summary"]["tools_analyzed"]:
            s = raw_findings["summary"]
            data["critical"]       = s["total_critical"]
            data["high"]           = s["total_high"]
            data["medium"]         = s["total_medium"]
            data["low"]            = s["total_low"]
            data["total"]          = data["critical"] + data["high"] + data["medium"] + data["low"]
            data["tools_analyzed"] = s["tools_analyzed"]

    dashboard = (
        scan_dir / "consolidated-reports" / "dashboards" / "security-dashboard.html"
    )
    if dashboard.exists():
        data["has_dashboard"] = True
        data["dashboard_url"] = f"/api/scans/{scan_id}/dashboard"

    ci_meta = _read_json(scan_dir / "ci-metadata.json")
    if ci_meta and ci_meta.get("source") == "github":
        data["ci_source"] = {
            "source":   "github",
            "repo":     ci_meta.get("repo", ""),
            "branch":   ci_meta.get("branch", ""),
            "commit":   ci_meta.get("commit", ""),
            "workflow": ci_meta.get("workflow", ""),
            "event":    ci_meta.get("event", ""),
            "run_id":   ci_meta.get("run_id"),
        }

    # Epyon STIG outputs are at the top level of scan_dir — aggregate ALL stig-results files
    stig_files = sorted(scan_dir.glob("stig-results-*.json"))
    if stig_files:
        stig_open = stig_pass = stig_na = stig_nr = stig_total = 0
        any_valid = False
        stig_reports: list[dict] = []
        for stig_file in stig_files:
            stig_results = _read_json(stig_file)
            if not stig_results or not isinstance(stig_results, dict):
                continue
            # Support both new wrapped format {assessments: {...}, token_usage: {...}}
            # and old flat format {vuln_id: {status, evidence}, ...}
            token_usage = {}
            if "assessments" in stig_results:
                token_usage  = stig_results.get("token_usage", {})
                stig_results = stig_results["assessments"]
            if not stig_results:
                continue
            any_valid = True
            s_open  = sum(1 for v in stig_results.values() if v.get("status") == "Open")
            s_pass  = sum(1 for v in stig_results.values() if v.get("status") == "Not a Finding")
            s_na    = sum(1 for v in stig_results.values() if v.get("status") == "Not Applicable")
            s_nr    = sum(1 for v in stig_results.values() if v.get("status") == "Not Reviewed")
            s_total = len(stig_results)
            stig_open  += s_open
            stig_pass  += s_pass
            stig_na    += s_na
            stig_nr    += s_nr
            stig_total += s_total
            # Derive the slug from the filename: stig-results-{slug}.json
            slug = stig_file.stem[len("stig-results-"):]
            # Derive the app slug from scan_id (pattern: {app_name}_{YYYY-MM-DD}_{HH-MM-SS})
            app_slug = re.sub(r"[^a-z0-9]+", "-", re.sub(r"_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$", "", scan_id).lower()).strip("-")
            md_file   = scan_dir / f"findings-{app_slug}-{slug}.md"
            cklb_file = scan_dir / f"findings-{app_slug}-{slug}.cklb"
            stig_reports.append({
                "slug":         slug,
                "open":         s_open,
                "pass":         s_pass,
                "na":           s_na,
                "nr":           s_nr,
                "total":        s_total,
                "has_md":       md_file.exists(),
                "has_cklb":     cklb_file.exists(),
                "md_url":       f"/api/scans/{scan_id}/stig-findings/{app_slug}-{slug}.md"   if md_file.exists()   else None,
                "cklb_url":     f"/api/scans/{scan_id}/stig-findings/{app_slug}-{slug}.cklb" if cklb_file.exists() else None,
                "token_usage":  token_usage,
            })
        if any_valid:
            data["stig_open"]    = stig_open
            data["stig_pass"]    = stig_pass
            data["stig_na"]      = stig_na
            data["stig_nr"]      = stig_nr
            data["stig_total"]   = stig_total
            data["stig_reports"] = stig_reports
            # Derive app slug from scan_id for primary findings filename
            _app_slug = re.sub(r"[^a-z0-9]+", "-", re.sub(r"_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$", "", scan_id).lower()).strip("-")
            _primary_md   = scan_dir / f"findings-{_app_slug}.md"
            _primary_cklb = scan_dir / f"findings-{_app_slug}.cklb"
            if _primary_md.exists():
                data["has_stig_report"] = True
                data["stig_report_url"] = f"/api/scans/{scan_id}/stig-findings-md"
            if _primary_cklb.exists():
                data["has_stig_cklb"] = True
                data["stig_cklb_url"] = f"/api/scans/{scan_id}/stig-findings-cklb"

    # ── Layer 20 — Comprehensive Model File Analysis (Enhanced Picklescan) ─────
    picklescan_data = parse_picklescan_dir(scan_dir)
    if picklescan_data:
        data["picklescan"] = picklescan_data

    # ── Layer 21 — Model Card Compliance ────────────────────────────────────
    modelcard_data = parse_modelcard_dir(scan_dir)
    if modelcard_data is not None:
        data["modelcard"] = modelcard_data

    # ── Layer 22 — Model Provenance & Threat Intelligence ───────────────────
    model_provenance_data = parse_model_provenance_dir(scan_dir)
    if model_provenance_data:
        data["model_provenance"] = model_provenance_data

    # ── Layer 23 — Inference Environment Security ───────────────────────────
    inference_security_data = parse_inference_security_dir(scan_dir)
    if inference_security_data:
        data["inference_security"] = inference_security_data

    # ── Layer 24 — ML Runtime Behavioral Analysis (Opt-in) ──────────────────
    ml_runtime_data = parse_ml_runtime_dir(scan_dir)
    if ml_runtime_data:
        data["ml_runtime"] = ml_runtime_data

    # ── Layer 19 — PQC Readiness ────────────────────────────────────────────
    pqc_readiness_data = parse_pqc_readiness_dir(scan_dir)
    if pqc_readiness_data:
        data["pqc_readiness"] = pqc_readiness_data

    # ── Layer 27 — Agent Preflight (Opt-in) ─────────────────────────────────
    agent_preflight_data = parse_agent_preflight_dir(scan_dir)
    if agent_preflight_data:
        data["agent_preflight"] = agent_preflight_data

    # ── Layer 17 — Network Discovery (PPSM) ─────────────────────────────────
    network_data = parse_network_discovery_dir(scan_dir)
    if network_data is not None:
        data["network_discovery"] = network_data

    # ── Test Coverage ────────────────────────────────────────────────────────
    coverage_data = parse_coverage_dir(scan_dir)
    if coverage_data is not None:
        data["test_coverage"] = coverage_data

    # ── Suppressed findings ──────────────────────────────────────────────────
    suppressed = parse_suppressed_findings(scan_dir)
    if suppressed:
        data["suppressed_findings"] = suppressed

    # ── Container Build & Supply Chain Evidence ──────────────────────────────
    data["build_evidence"] = parse_build_evidence(scan_dir)

    # ── Enrichment summary (CISA KEV / NVD totals) ───────────────────────────
    enrichment = parse_enrichment_summary(scan_dir)
    if enrichment:
        data["enrichment"] = enrichment

    # ── Overall PASS/FAIL gate ────────────────────────────────────────────────
    # Dashboard-only verdict: FAIL on more than 10 Critical vulnerabilities, any malware or
    # secret, or more than 50 High findings. Mirrors check-severity-gate.sh's defaults
    # (CRITICAL_THRESHOLD=11, HIGH_THRESHOLD=51, IRIS-3376) and does not affect GitHub
    # Actions exit codes or CI behavior (those are governed by the actual gate run).
    misconfig = parse_misconfiguration_findings(scan_dir)
    misconfig_summary = misconfig.get("summary", {})
    data["misconfig_critical"] = misconfig_summary.get("total_critical", 0)
    data["misconfig_high"]     = misconfig_summary.get("total_high", 0)
    data["gate_status"] = compute_gate_status(
        data["critical"], data["high"], data["misconfig_critical"],
    )

    return data


# Dashboard FAIL thresholds (fail at or above): up to 10 Critical and up to 50 High pass,
# counted separately (IRIS-3376, approved by Ronnie Nelson). Keep in sync with
# check-severity-gate.sh's CRITICAL_THRESHOLD / HIGH_THRESHOLD.
DEFAULT_CRITICAL_THRESHOLD = 11
DEFAULT_HIGH_THRESHOLD = 51


def compute_gate_status(
    critical: int,
    high: int,
    misconfig_critical: int,
    high_threshold: int = DEFAULT_HIGH_THRESHOLD,
    critical_threshold: int = DEFAULT_CRITICAL_THRESHOLD,
) -> str:
    """Overall scan verdict shown on the dashboard:

    - FAIL if any malware hit or secret is present (misconfig_critical > 0) —
      zero tolerance, no threshold.
    - FAIL if Critical vulnerabilities meet or exceed `critical_threshold`.
    - FAIL if High findings meet or exceed `high_threshold`.
    - PASS otherwise.

    Counts below a threshold intentionally PASS.
    """
    if misconfig_critical > 0:
        return "fail"
    if critical >= critical_threshold:
        return "fail"
    if high >= high_threshold:
        return "fail"
    return "pass"


def _layer_status_notes(scan_dir: Path) -> list[dict]:
    """Warn about layers whose own status.json says they failed or were skipped, so a
    layer that did not actually run can never pass for a clean result."""
    notes: list[dict] = []
    for status_file in sorted(scan_dir.glob("*/status.json")):
        data = _read_json(status_file)
        if not data:
            continue
        state = data.get("status")
        if state not in ("failed", "error", "skipped"):
            continue
        tool = data.get("tool") or status_file.parent.name
        reason = data.get("reason") or "no reason recorded"
        if "malicious" in reason:
            continue  # picklescan reports "failed" when it detects threats; that layer did run
        notes.append({
            "layer": f"{tool}",
            "severity": "warning",
            "message": f"{'Did not run' if state == 'skipped' else 'Failed'}: {reason}. "
                       "Findings from this layer are not included in this scan.",
        })
    return notes


def parse_scan_environment_notes(scan_dir: Path) -> list[dict]:
    """Surface environment-dependent gaps that make vulnerability counts
    non-comparable across environments scanning the same target (e.g. a
    baseline-image registry pull failing on this host — classified by
    classify_docker_pull_failure() as a rate limit, missing credentials, an
    unknown tag, or a network/registry issue — or an auto-exclusion filter
    dropping an entire package ecosystem). Read from anchore/status.json, written by
    run-anchore-scan.sh. Returns an empty list when nothing noteworthy
    occurred, so this adds no noise to clean/complete runs.
    """
    notes: list[dict] = _layer_status_notes(scan_dir)
    status = _read_json(scan_dir / "anchore" / "status.json")
    if not status:
        return notes

    baseline_status = status.get("baseline_scan_status")
    if baseline_status in ("failed_pull", "scan_failed"):
        notes.append({
            "layer": "Anchore — Approved Base Images",
            "severity": "warning",
            "message": status.get("baseline_scan_reason")
                or "Baseline/approved base image scan did not complete; "
                   "this run's counts may be lower than an environment where it succeeded.",
        })

    exclude_types = status.get("exclude_types_applied") or []
    if exclude_types:
        notes.append({
            "layer": "Anchore — Container Image Scan",
            "severity": "info",
            "message": (
                f"Package type(s) {', '.join(exclude_types)} were auto-excluded "
                f"as build-stage dependencies ({status.get('exclude_types_source', 'auto-detected')}). "
                "If the scanned image ships compiled binaries in an excluded "
                "ecosystem, this run's counts may be lower than expected."
            ),
        })

    return notes


def load_scan_complete(scan_dir: Path, epyon_root: Path) -> dict:
    """Single source of truth for a fully-populated scan object.

    Used by both the live Web UI (``GET /api/scans/{id}``) and the self-contained
    HTML dashboard generator so the two can never drift apart.
    """
    data = load_scan(scan_dir, epyon_root)
    data["findings"]          = load_enriched_findings(scan_dir) or parse_scan_findings(scan_dir)
    data["ml_findings"]       = parse_ml_findings(scan_dir)
    data["misconfigurations"] = parse_misconfiguration_findings(scan_dir)
    data["sbom"]              = load_sbom_packages(scan_dir)
    data["api_discovery"]     = load_api_discovery(scan_dir)
    data["ssp_evidence"]      = parse_ssp_evidence_matrix(scan_dir)
    data["environment_notes"] = parse_scan_environment_notes(scan_dir)
    return data


def get_status(scan: dict) -> str:
    if not scan or not scan.get("scan_id"):
        return "unknown"
    for sev in ("critical", "high", "medium", "low"):
        if scan.get(sev, 0) > 0:
            return sev
    return "clean"
