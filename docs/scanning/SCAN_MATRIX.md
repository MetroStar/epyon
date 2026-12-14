# Quartz-Evaluator Scan Matrix

> 💡 **For Layer 0 container build and release evidence details**, see **[docs/scanning/CONTAINER_BUILD_AND_EVIDENCE_GUIDE.md](CONTAINER_BUILD_AND_EVIDENCE_GUIDE.md)**.

This table shows which layers run in each scan mode. Layers marked ✅ run by default; ⬜ means skipped; 🔧 means opt-in only (requires an explicit flag).

| # | Layer | Tool | `quick` | `nightly` | `full` | `stig` | Override Flag |
|---|-------|------|:-------:|:---------:|:------:|:------:|---------------|
| 1  | SBOM Generation        | Syft          | ✅ | ✅ | ✅ | ⬜ | `SKIP_SBOM=true` |
| 2  | Secret Detection       | TruffleHog    | ✅ | ✅ | ✅ | ⬜ | `SKIP_TRUFFLEHOG=true` |
| 3  | Code Quality           | SonarQube     | ⬜ | ✅ | ✅ | ⬜ | `SKIP_SONAR=true` / `RUN_SONAR_IN_QUICK=true` |
| 4  | Malware Detection      | ClamAV        | ⬜ | ✅ | ✅ | ⬜ | `SKIP_CLAMAV=true` |
| 5  | Helm Chart Build       | Helm          | ⬜ | ✅ | ✅ | ⬜ | `SKIP_HELM=true` |
| 6  | IaC Security           | Checkov       | ⬜ | ✅ | ✅ | ⬜ | `SKIP_CHECKOV=true` |
| 7  | Container Security     | Trivy         | ✅ | ✅ | ✅ | ⬜ | `SKIP_TRIVY=true` |
| 8  | Vulnerability Scanning | Grype         | ✅ | ✅ | ✅ | ⬜ | `SKIP_GRYPE=true` |
| 8.5| Direct Dependency Scan | pip-audit     | ✅ | ✅ | ✅ | ⬜ | `SKIP_PIP_AUDIT=true` |
| 11.7| Node Dependency Audit (lockfile-less) | npm audit | ✅ | ✅ | ✅ | ⬜ | `SKIP_NPM_AUDIT=true` |
| 11.8| SAST | Semgrep | ✅ | ✅ | ✅ | ⬜ | `SKIP_SEMGREP=true` |
| 8.6| Python Safety Check    | safety        | ✅ | ✅ | ✅ | ⬜ | `SKIP_SAFETY=true` |
| 9  | EOL Detection          | Xeol          | ⬜ | ✅ | ✅ | ⬜ | `SKIP_XEOL=true` |
| 10 | Container Analysis     | Anchore       | ⬜ | ✅ | ✅ | ⬜ | `SKIP_ANCHORE=true` |
| 11 | API Discovery          | Custom        | ⬜ | ✅ | ✅ | ⬜ | `SKIP_API_DISCOVERY=true` |
| 12 | LLM Security Probing   | Garak         | ⬜ | ⬜ | ⬜ | ⬜ | `RUN_GARAK=true` (always opt-in) |
| 13 | STIG Compliance        | AI Assessment | ⬜ | ⬜ | ⬜ | ✅ | workflow input `run_stig: true` or `scan_mode: stig` (opt-in; otherwise the workflow sets `SKIP_STIG=true`) |
| 14 | Model File Analysis    | picklescan-enhanced | ⬜ | ✅ | ✅ | ⬜ | `RUN_PICKLESCAN=true/false` |
| 15 | Model Card Compliance  | Custom        | ⬜ | ✅ | ✅ | ⬜ | `RUN_MODELCARD=true/false` |
| 16 | Network Discovery      | nmap/static   | ⬜ | ✅ | ✅ | ⬜ | `SKIP_NETWORK_DISCOVERY=true` |
| 18 | Model Provenance       | Custom        | ⬜ | ✅ | ✅ | ⬜ | `RUN_MODEL_PROVENANCE=true/false` |
| 19 | Inference Security     | Custom        | ⬜ | ✅ | ✅ | ⬜ | `RUN_INFERENCE_SECURITY=true/false` |
| 20 | ML Runtime Analysis    | Custom        | ⬜ | ⬜ | ⬜ | ⬜ | `RUN_ML_RUNTIME=true` (always opt-in) |
| 21 | Compromised Source Detection | Custom  | ⬜ | ✅ | ✅ | ⬜ | `RUN_COMPROMISED_SOURCE=true/false` |

## Scheduled Scan Modes (scan-private-repo.yml)

| Schedule | Mode | STIG |
|----------|------|------|
| Mon–Sat 02:00 UTC | `nightly` | ⬜ Skipped (not enabled) |
| Sun 02:00 UTC | `full` | ✅ Runs (`run_stig: true`) |
| Manual dispatch | Selected mode | ✅ Only if `scan_mode=stig` or `run_stig: true` |
| CI push to main | `full` | ⬜ Skipped (opt-in only) |
| CI pull request | `quick` | ⬜ Skipped (opt-in only) |

## Notes

- **`quick`** — Fast feedback on PRs. Runs only the dependency and secrets layers (1, 2, 7, 8, 8.5, 8.6). Completes in ~3–5 minutes.
- **`nightly`** — Full vulnerability coverage without the expensive AI-powered layers. Ideal for Mon–Sat automated runs. Not offered as a scan type on the Run Scan page (every layer it runs is identical to `full` except STIG, which `full` already treats as opt-in) — it is still accepted by the CLI/API and used by the GitHub Actions schedule; scan history keeps grouping `full`/`nightly` scans together.
- **`full`** — All layers except STIG by default. STIG (Layer 13) requires explicit opt-in via `run_stig: true` or `scan_mode: stig`.
- **`stig`** — Runs only Layer 13 (STIG compliance assessment). Skips all other layers.
- **`stig`** — STIG-only run. Skips layers 1–12 entirely and runs only the Layer 13 compliance assessment.
- **Layer 8.5 (pip-audit)** and **Layer 8.6 (safety)** are complementary Python dependency scanners. pip-audit queries GitHub Advisories; safety queries NVD + PyPI. Together they catch CVEs that SBOM-based scanners (Syft/Grype) miss. Run both in all modes for maximum Python coverage. Requires `pip-audit` and `safety` to be installed. **Layer 8.5 Enhanced**: Now includes ML-aware typosquatting detection and ML framework CVE highlighting.
- **Layer 12 (Garak)** is always opt-in regardless of scan mode — requires `RUN_GARAK=true` and `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`.
- **Layer 13 (STIG)** requires `OPENAI_API_KEY`. Without it, all controls are marked `Not Reviewed`. **Enhanced**: Includes 15 ML/AI security controls when ML layers are enabled.
- **Layer 14 (Model File Analysis)** auto-enables in `full`/`nightly` but is no-op if no model weight files found. **Enhanced**: Multi-format scanner detects malicious code in pickle, PyTorch JIT, ONNX, TensorFlow, and config files.
- **Layer 15 (Model Card)** auto-enables in `full`/`nightly` but is no-op if no README/model card found.
- **Layer 16 (Network Discovery)** runs static config analysis in all modes. Active nmap scanning requires `NMAP_TARGET=<host>`.
- **Layer 18 (Model Provenance)** validates model authenticity via blocklist, typosquatting detection, and optional GPG/HuggingFace checks. Auto-enables in `full`/`nightly`.
- **Layer 19 (Inference Security)** scans Dockerfile/docker-compose/K8s manifests for infrastructure misconfigurations. Auto-enables in `full`/`nightly`.
- **Layer 20 (ML Runtime Analysis)** is always opt-in due to resource intensity — requires `RUN_ML_RUNTIME=true` and Docker/Podman. Sandboxed model loading with behavior monitoring (~1 min per model).
- **Layer 21 (Compromised Source Detection)** cross-references package manager configs, container manifests, and SBOMs against `configuration/compromised-sources.json` (disclosed artifact-repository compromises, e.g. CVE-2026-82329 / OpenInfra Nordix Artifactory). Flags references at `high`/`medium`/`low` confidence based on whether the reference was last modified inside the confirmed incident window (best-effort via `git log`). Auto-enables in `full`/`nightly`; lightweight, no Docker required.
- All layers respect a per-tool `SKIP_<LAYER>=true` environment variable for manual opt-out in any mode.
