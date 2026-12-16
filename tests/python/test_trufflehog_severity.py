"""Unverified TruffleHog detections must be graded like generate-scan-findings-summary.sh,
so the UI doesn't show HIGH findings (and a failing gate) that the CI scan doesn't."""
from __future__ import annotations

import json


def _hit(detector, verified=False, custom_name=None):
    return {
        "SourceMetadata": {"Data": {"Filesystem": {"file": "/workspace/a.env", "line": 1}}},
        "DetectorName": detector,
        "Verified": verified,
        "ExtraData": {"name": custom_name} if custom_name else None,
    }


def test_unverified_severity_matches_ci_summary(parsers, tmp_path):
    scan_dir = tmp_path / "scan"
    (scan_dir / "trufflehog").mkdir(parents=True)
    hits = [
        _hit("CustomRegex", custom_name="HardcodedPassword"),
        _hit("Dockerhub"),
        _hit("PrivateKey"),
        _hit("Postgres"),
        _hit("GitHubOauth2"),
        _hit("Dockerhub", verified=True),
    ]
    (scan_dir / "trufflehog" / "trufflehog-filesystem-results.json").write_text(
        "\n".join(json.dumps(h) for h in hits)
    )
    sev = [f["severity"] for f in parsers.parse_trufflehog_dir(scan_dir)]
    assert sev == ["low", "low", "high", "medium", "medium", "critical"]
