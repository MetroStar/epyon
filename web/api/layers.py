"""Layer numbering scheme.

Layers are numbered 1-27 and grouped by domain (supply chain, code, infrastructure,
cryptography, ML/AI, compliance). Scans recorded before the renumbering carry the
old numbers (including 8.5, 8.6, 11.7, 11.8) in `layers_requested`; LEGACY_TO_NEW
translates those when a scan's metadata has no `layer_scheme` marker.
"""
from __future__ import annotations

LAYER_SCHEME = 2

LEGACY_TO_NEW: dict[str, str] = {
    "1": "1",      # SBOM Generation
    "8": "2",      # Vulnerability Scanning (Grype)
    "8.5": "3",    # Python Dependency Audit (pip-audit)
    "8.6": "4",    # Python Safety Check
    "11.7": "5",   # Node Dependency Audit (npm audit)
    "9": "6",      # EOL Detection (Xeol)
    "21": "7",     # Compromised Source Detection
    "2": "8",      # Secret Detection (TruffleHog)
    "11.8": "9",   # SAST (Semgrep)
    "3": "10",     # Code Quality (SonarQube)
    "4": "11",     # Malware Detection (ClamAV)
    "17": "12",    # Mobile Code Detection
    "6": "13",     # IaC Security (Checkov)
    "5": "14",     # Helm Chart Build
    "7": "15",     # Container Security (Trivy)
    "10": "16",    # Container Analysis (Anchore)
    "16": "17",    # Network Discovery
    "11": "18",    # API Discovery
    "22": "19",    # PQC Readiness
    "14": "20",    # Model File Analysis
    "15": "21",    # Model Card Compliance
    "18": "22",    # Model Provenance & Threat Intelligence
    "19": "23",    # Inference Environment Security
    "20": "24",    # ML Runtime Analysis (opt-in)
    "12": "25",    # LLM Security Probing (opt-in)
    "13": "26",    # STIG Compliance (opt-in)
    # 27 (Agent Preflight, opt-in) is new in scheme 2 and has no legacy number
}


def translate_legacy_layers(layers: list) -> list[str]:
    """Map pre-renumbering layer numbers to the current scheme, sorted numerically."""
    mapped = {LEGACY_TO_NEW.get(str(n), str(n)) for n in layers}
    return sorted(mapped, key=lambda n: (float(n), n))
