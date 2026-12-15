# Quartz-Evaluator Scan Matrix

> 💡 **For Layer 0 container build and release evidence details**, see **[docs/scanning/CONTAINER_BUILD_AND_EVIDENCE_GUIDE.md](CONTAINER_BUILD_AND_EVIDENCE_GUIDE.md)**.

This table shows which layers run in each scan mode. Layers marked ✅ run by default; ⬜ means skipped; 🔧 means opt-in only (requires an explicit flag).

Layers are numbered 1–27 and grouped by domain: **1–7** supply chain, **8–12** code & secrets, **13–18** infrastructure & containers, **19** cryptography, **20–25** ML/AI security (24–25 opt-in), **26** compliance (STIG, opt-in), **27** agent safety (Agent Preflight, opt-in). Execution order in the runners is dependency-driven and does not follow these numbers.

| # | Layer | Tool | `quick` | `nightly` | `full` | `stig` | Override Flag |
|---|-------|------|:-------:|:---------:|:------:|:------:|---------------|
| 1 | SBOM Generation        | Syft          | ✅ | ✅ | ✅ | ⬜ | `SKIP_SBOM=true` |
| 2 | Vulnerability Scanning | Grype         | ✅ | ✅ | ✅ | ⬜ | `SKIP_GRYPE=true` |
| 3 | Direct Dependency Scan | pip-audit     | ✅ | ✅ | ✅ | ⬜ | `SKIP_PIP_AUDIT=true` |
| 4 | Python Safety Check    | safety        | ✅ | ✅ | ✅ | ⬜ | `SKIP_SAFETY=true` |
| 5 | Node Dependency Audit (lockfile-less) | npm audit | ✅ | ✅ | ✅ | ⬜ | `SKIP_NPM_AUDIT=true` |
| 6 | EOL Detection          | Xeol          | ⬜ | ✅ | ✅ | ⬜ | `SKIP_XEOL=true` |
| 7 | Compromised Source Detection | Custom  | ⬜ | ✅ | ✅ | ⬜ | `RUN_COMPROMISED_SOURCE=true/false` |
| 8 | Secret Detection       | TruffleHog    | ✅ | ✅ | ✅ | ⬜ | `SKIP_TRUFFLEHOG=true` |
| 9 | SAST | Semgrep | ✅ | ✅ | ✅ | ⬜ | `SKIP_SEMGREP=true` |
| 10| Code Quality           | SonarQube     | ⬜ | ✅ | ✅ | ⬜ | `SKIP_SONAR=true` / `RUN_SONAR_IN_QUICK=true` |
| 11| Malware Detection      | ClamAV        | ⬜ | ✅ | ✅ | ⬜ | `SKIP_CLAMAV=true` |
| 12 | Mobile Code Detection | Custom | ⬜ | ⬜ | ⬜ | ⬜ | `SKIP_MOBILE_CODE=true` (local runner `run-target-security-scan.sh` only) |
| 13| IaC Security           | Checkov       | ⬜ | ✅ | ✅ | ⬜ | `SKIP_CHECKOV=true` |
| 14| Helm Chart Build       | Helm          | ⬜ | ✅ | ✅ | ⬜ | `SKIP_HELM=true` |
| 15| Container Security     | Trivy         | ✅ | ✅ | ✅ | ⬜ | `SKIP_TRIVY=true` |
| 16| Container Analysis     | Anchore       | ⬜ | ✅ | ✅ | ⬜ | `SKIP_ANCHORE=true` |
| 17| Network Discovery      | nmap/static   | ⬜ | ✅ | ✅ | ⬜ | `SKIP_NETWORK_DISCOVERY=true` |
| 18| API Discovery          | Custom        | ⬜ | ✅ | ✅ | ⬜ | `SKIP_API_DISCOVERY=true` |
| 19| PQC Readiness         | Custom        | ⬜ | ✅ | ✅ | ⬜ | `RUN_PQC_READINESS=true/false` |
| 20| Model File Analysis    | picklescan-enhanced | ⬜ | ✅ | ✅ | ⬜ | `RUN_PICKLESCAN=true/false` |
| 21| Model Card Compliance  | Custom        | ⬜ | ✅ | ✅ | ⬜ | `RUN_MODELCARD=true/false` |
| 22| Model Provenance       | Custom        | ⬜ | ✅ | ✅ | ⬜ | `RUN_MODEL_PROVENANCE=true/false` |
| 23| Inference Security     | Custom        | ⬜ | ✅ | ✅ | ⬜ | `RUN_INFERENCE_SECURITY=true/false` |
| 24| ML Runtime Analysis    | Custom        | ⬜ | ⬜ | ⬜ | ⬜ | `RUN_ML_RUNTIME=true` (always opt-in) |
| 25| LLM Security Probing   | Garak         | ⬜ | ⬜ | ⬜ | ⬜ | `RUN_GARAK=true` (always opt-in) |
| 26| STIG Compliance        | AI Assessment | ⬜ | ⬜ | ⬜ | ✅ | workflow input `run_stig: true` or `scan_mode: stig` (opt-in; otherwise the workflow sets `SKIP_STIG=true`) |
| 27| Agent Preflight Policy Check | Custom | ⬜ | ⬜ | ⬜ | ⬜ | opt-in: `RUN_AGENT_PREFLIGHT=true` (advisory; `SKIP_AGENT_PREFLIGHT=true` to force off) |

## Scheduled Scan Modes (scan-private-repo.yml)

| Schedule | Mode | STIG |
|----------|------|------|
| Mon–Sat 02:00 UTC | `nightly` | ⬜ Skipped (not enabled) |
| Sun 02:00 UTC | `full` | ✅ Runs (`run_stig: true`) |
| Manual dispatch | Selected mode | ✅ Only if `scan_mode=stig` or `run_stig: true` |
| CI push to main | `full` | ⬜ Skipped (opt-in only) |
| CI pull request | `quick` | ⬜ Skipped (opt-in only) |

## Notes

- **`quick`** — Fast feedback on PRs. Runs only the dependency and secrets layers (1, 2, 3, 4, 5, 8, 9, 15). Completes in ~3–5 minutes.
- **`nightly`** — Full vulnerability coverage without the expensive AI-powered layers. Ideal for Mon–Sat automated runs. Not offered as a scan type on the Run Scan page (every layer it runs is identical to `full` except STIG, which `full` already treats as opt-in) — it is still accepted by the CLI/API and used by the GitHub Actions schedule; scan history keeps grouping `full`/`nightly` scans together.
- **`full`** — All layers except STIG by default. STIG (Layer 26) requires explicit opt-in via `run_stig: true` or `scan_mode: stig`.
- **`stig`** — Runs only Layer 26 (STIG compliance assessment). Skips all other layers.
- **`stig`** — STIG-only run. Skips every other layer entirely and runs only the Layer 26 compliance assessment.
- **Layer 3 (pip-audit)** and **Layer 4 (safety)** are complementary Python dependency scanners. pip-audit queries GitHub Advisories; safety queries NVD + PyPI. Together they catch CVEs that SBOM-based scanners (Syft/Grype) miss. Run both in all modes for maximum Python coverage. Requires `pip-audit` and `safety` to be installed. **Layer 3 Enhanced**: Now includes ML-aware typosquatting detection and ML framework CVE highlighting.
- **Layer 25 (Garak)** is always opt-in regardless of scan mode — requires `RUN_GARAK=true` and `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`.
- **Layer 26 (STIG)** requires `OPENAI_API_KEY`. Without it, all controls are marked `Not Reviewed`. **Enhanced**: Includes 15 ML/AI security controls when ML layers are enabled.
- **Layer 20 (Model File Analysis)** auto-enables in `full`/`nightly` but is no-op if no model weight files found. **Enhanced**: Multi-format scanner detects malicious code in pickle, PyTorch JIT, ONNX, TensorFlow, and config files.
- **Layer 21 (Model Card)** auto-enables in `full`/`nightly` but is no-op if no README/model card found.
- **Layer 17 (Network Discovery)** runs static config analysis in all modes. Active nmap scanning requires `NMAP_TARGET=<host>`.
- **Layer 22 (Model Provenance)** validates model authenticity via blocklist, typosquatting detection, and optional GPG/HuggingFace checks. Auto-enables in `full`/`nightly`.
- **Layer 23 (Inference Security)** scans Dockerfile/docker-compose/K8s manifests for infrastructure misconfigurations. Auto-enables in `full`/`nightly`.
- **Layer 24 (ML Runtime Analysis)** is always opt-in due to resource intensity — requires `RUN_ML_RUNTIME=true` and Docker/Podman. Sandboxed model loading with behavior monitoring (~1 min per model).
- **Layer 7 (Compromised Source Detection)** cross-references package manager configs, container manifests, and SBOMs against `configuration/compromised-sources.json` (disclosed artifact-repository compromises, e.g. CVE-2026-82329 / OpenInfra Nordix Artifactory). Flags references at `high`/`medium`/`low` confidence based on whether the reference was last modified inside the confirmed incident window (best-effort via `git log`). Auto-enables in `full`/`nightly`; lightweight, no Docker required.
- **Layer 19 (PQC Readiness)** inventories cryptographic algorithms in source, config, PEM keys/certificates and dependency manifests, flags quantum-vulnerable ones (RSA, DH, DSA, ECDH, ECDSA/EdDSA, AES-128), and detects PQC adoption signals (ML-KEM, ML-DSA, SLH-DSA, hybrid groups, liboqs). Findings are advisory (key establishment = Medium, signatures = Low), never fail the scan, and are not synced to Jira. Also emits a best-effort CycloneDX CBOM (`pqc-readiness/cbom.cdx.json`). Auto-enables in `full`/`nightly`; lightweight, no Docker required.
- All layers respect a per-tool `SKIP_<LAYER>=true` environment variable for manual opt-out in any mode.
