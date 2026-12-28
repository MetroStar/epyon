# Quartz-Evaluator

**Absolute Security Control**

Quartz-Evaluator is a comprehensive DevSecOps security architecture designed to orchestrate, execute, and consolidate security scanning across the entire software delivery lifecycle.

Built for modern pipelines, Quartz-Evaluator provides:
- Unified orchestration of multiple security tools
- Consistent, repeatable security enforcement
- Centralized reporting and visibility
- Extensible architecture for evolving security needs

Quartz-Evaluator is designed to be opinionated, automated, and decisive — empowering teams to move fast without sacrificing security.

---

## Overview

For an Ollama-compatible endpoint supporting schema-constrained output and
`reasoning_effort=none`, set `EPYON_AI_STRUCTURED_OUTPUT=true`. STIG batches
request and validate one JSON assessment per control; exhausted retries cannot
pass complete-scan enforcement. Existing hosted configurations remain opt-in.

### STIG assessment performance

STIG reuse is opt-in through `EPYON_CACHE_DIR` and requires an immutable model
digest: set `EPYON_STIG_MODEL_REVISION` or point
`EPYON_STIG_MODEL_IDENTITY_URL` at a trusted Ollama `/api/tags` endpoint.
Only complete, validated assessments with identical application, repository
contents (including untracked, non-ignored source files), supplied source/context,
STIG definitions, model digest, endpoint, assessment implementation and settings
are reused. Any difference requires a fresh assessment; unknown model identity
or a non-Git target disables reuse with a warning. Failed/incomplete assessments
are never cached. The cache holds at most 128 entries for
`EPYON_STIG_CACHE_TTL` seconds (default 86400). Outputs retain all control results,
the original assessment timestamp and explicit reuse provenance.
Generated directories such as Maven `target`, Sonar `.scannerwork`, and build
outputs are excluded from AI source context and untracked-file fingerprints;
their changing timestamps are not application changes. Tracked files are always
fingerprinted, even under these directories. This does not skip compiled-code
Sonar analysis, vulnerability scans, or current scanner-finding context.

`EPYON_STIG_BATCH_SIZE` accepts 1-10 controls per request.
`EPYON_STIG_CONCURRENCY` accepts 1-4 concurrent requests (default 1). `EPYON_STIG_SAMPLES` (1-7, default 1; also set under Settings → AI, which takes precedence) runs several independent responses per batch and sends only disputed controls to a synthesis call; it multiplies AI cost and time.
Concurrent results are merged in control order; every batch still uses the
same exact-control validation, retry and strict completion rules.
With `EPYON_AI_STRUCTURED_OUTPUT=true`, the response schema requires one named
property per control, with an identifier constrained to that property. This
prevents duplicate IDs in larger batches; exported reports still use the same
assessment format. Missing, extra, duplicate, or mismatched keys fail validation.
Local requests select at most 6 KB of relevant manual documentation per batch,
in addition to the existing code context. Their output reservation is bounded
to 1,024 tokens per control (at least 2,048, never above the configured limit),
so the default 16,384-token reservation does not unnecessarily halve the input
window. All controls, evidence requirements, safety and completeness gates remain.
Cache storage must be writable only by trusted scanner jobs. Do not mount it
into untrusted pull-request workloads.
Quartz-Evaluator is a **production-ready, enterprise-grade** 26-layer DevSecOps security platform with a FastAPI-backed web UI, comprehensive test coverage, baseline scanning, automated comparison, and isolated scan directory architecture. Built for real-world applications with Docker-based tooling and 886 automated tests.

**Version: 3.96.0** · **Updated: December 22, 2026**

CI scan manifests record the repository and exact commit of the supplied scanned
checkout, including subdirectory and gitfile-backed targets. A non-Git target or
an unborn checkout retains unknown identity fields; a successful scan alone does
not establish that an assessment's requested revision was scanned.

An optional, separate [scan-evidence attestation workflow](docs/integrations/SCAN_EVIDENCE_ATTESTATIONS.md)
finalizes report hashes and uses GitHub artifact attestations on a fresh runner,
without executing scanner or target code. It requires separately reviewed caller
permissions and established consumer verification; existing callers remain
unchanged, and signing does not establish clean findings or control satisfaction.

## 🌍 Platform Support

Quartz-Evaluator is **cross-platform compatible** and runs on:

| Platform | Shell | Status | Notes |
|----------|-------|--------|-------|
| **Linux** | bash 4.0+ | ✅ Fully Supported | Primary development platform |
| **macOS** | bash 4.0+<br>zsh (auto-switches) | ✅ Fully Supported | Auto-detects shell, re-execs in bash if needed |
| **Windows** | Git Bash<br>WSL<br>Cygwin | ✅ Fully Supported | Git Bash recommended<br>WSL2 fully supported<br>Native PowerShell/CMD not supported |

### Shell Compatibility

**Automatic Shell Detection**: Quartz-Evaluator automatically detects your shell and switches to bash if needed. You don't need to manually invoke bash.

```bash
# All of these work — Epyon auto-detects and switches to bash:
./epyon.sh /path/to/project              # ✅ Works in zsh, bash, sh
zsh ./epyon.sh /path/to/project          # ✅ Auto-switches to bash
bash ./epyon.sh /path/to/project         # ✅ Already bash
```

**Requirements**:
- **bash 4.0 or later** (for associative arrays, parameter expansion)
- macOS users: System bash is 3.2 — install bash 4+ via Homebrew: `brew install bash`

**Windows Users**:
- **Git Bash** (recommended): Included with [Git for Windows](https://git-scm.com/download/win)
- **WSL2** (recommended): Full Linux compatibility
- **Cygwin**: Supported with bash package installed
- **PowerShell/CMD**: Not supported — use Git Bash or WSL

### Quick Platform-Specific Setup

<details>
<summary><b>macOS Setup</b></summary>

```bash
# Install bash 4+ via Homebrew (system bash is 3.2)
brew install bash

# Verify bash version
bash --version  # Should show 4.0 or higher

# Run Epyon (auto-detects shell)
./epyon.sh /path/to/project
```
</details>

<details>
<summary><b>Windows Setup (Git Bash)</b></summary>

1. **Install Git for Windows**: https://git-scm.com/download/win
   - ✅ Includes Git Bash with bash 4+
   - ✅ Includes common Unix tools (grep, sed, awk)

2. **Open Git Bash** (not PowerShell/CMD)

3. **Run Quartz-Evaluator**:
```bash
cd /c/Users/YourName/epyon
./epyon.sh /path/to/project
```
</details>

<details>
<summary><b>Windows Setup (WSL2)</b></summary>

1. **Install WSL2**:
```powershell
# Run in PowerShell as Administrator
wsl --install
```

2. **Install Docker Desktop** (enables Docker in WSL):
   - Download: https://docker.com
   - Enable "Use WSL 2 based engine" in Docker Desktop settings

3. **Run Quartz-Evaluator in WSL**:
```bash
# In WSL terminal (Ubuntu, Debian, etc.)
./epyon.sh /path/to/project
```
</details>

## 📋 Prerequisites

Before using this security architecture, ensure you have the following tools installed and configured.

### 🐳 Container Runtime (Required)
All security tools run in containers. **Quartz-Evaluator is container-engine-agnostic** and supports multiple runtimes:

**Supported Container Runtimes:**
- **Docker** (Docker Engine, Docker Desktop) - Most common
- **Podman** - Rootless alternative, no daemon required
- **nerdctl** - containerd CLI, Docker-compatible
- **Alternative distributions** - Colima, Rancher Desktop, OrbStack

Scripts automatically detect and use whichever runtime you have installed.

**Docker Engine (Recommended for Linux/CI):**
```bash
# Ubuntu/Debian
sudo apt-get update && sudo apt-get install docker.io docker-compose
sudo systemctl start docker && sudo systemctl enable docker
sudo usermod -aG docker $USER  # Add your user to docker group

# IMPORTANT: After adding to docker group, you must:
# - Log out and log back in, OR
# - Open a new terminal session, OR
# - Run: exec su -l $USER
```

**Podman (Docker Alternative - No Daemon Required):**
```bash
# Ubuntu/Debian
sudo apt-get update && sudo apt-get install podman

# Fedora/RHEL
sudo dnf install podman

# Verify
podman info
```

**Docker Desktop (GUI Option for macOS/Windows):**
```bash
# macOS
brew install --cask docker

# Or download from https://docker.com
```

**Docker Alternatives (macOS):**
```bash
# Colima (Lightweight, no GUI)
brew install colima docker docker-compose
colima start

# Rancher Desktop (GUI alternative to Docker Desktop)
brew install --cask rancher

# OrbStack (Fast, native macOS)
brew install --cask orbstack
```

**Verify Installation:**
```bash
# Method 1: Use the built-in runtime check (recommended)
./scripts/shell/check-docker-runtime.sh

# Method 2: Manual verification
docker --version      # or: podman --version
docker info          # Should show your runtime details
docker run hello-world

# If you see permission errors, see Troubleshooting section below
```

### ☁️ AWS CLI (Required for ECR Integration)
Required for AWS ECR authentication and container registry operations:

```bash
# macOS
brew install awscli

# Ubuntu/Debian
sudo apt-get install awscli

# Configure AWS credentials
aws configure
# Enter: AWS Access Key ID, Secret Access Key, Region (e.g., us-east-1)

# Verify installation
aws --version
aws sts get-caller-identity
```

### 📊 SonarQube Setup (Layer 15 - Code Quality Analysis)

SonarQube provides code quality analysis, test coverage metrics, and security vulnerability detection. You can use either a hosted SonarQube server or run one locally.

#### Option A: Using an Existing SonarQube Server

If your organization has a SonarQube server, create a `.env.sonar` file in the repository root:

```bash
# .env.sonar - SonarQube authentication configuration
export SONAR_HOST_URL='https://your-sonarqube-server.com'
export SONAR_TOKEN='your_sonarqube_token_here'
```

**To generate a SonarQube token:**
1. Log in to your SonarQube server
2. Go to **My Account** → **Security** → **Generate Tokens**
3. Create a new token with appropriate permissions
4. Copy the token to your `.env.sonar` file

#### Option B: Running SonarQube Locally with Docker

For local development or testing, run SonarQube using Docker:

```bash
# Create a Docker network for SonarQube
docker network create sonarqube-network

# Start SonarQube server (Community Edition - free)
docker run -d --name sonarqube \
  --network sonarqube-network \
  -p 9000:9000 \
  -v sonarqube_data:/opt/sonarqube/data \
  -v sonarqube_logs:/opt/sonarqube/logs \
  -v sonarqube_extensions:/opt/sonarqube/extensions \
  sonarqube:lts-community

# Wait for SonarQube to start (may take 1-2 minutes)
echo "Waiting for SonarQube to start..."
until curl -s http://localhost:9000/api/system/status | grep -q '"status":"UP"'; do
  sleep 5
done
echo "SonarQube is ready!"
```

**Initial SonarQube Configuration:**
1. Open http://localhost:9000 in your browser
2. Login with default credentials: `admin` / `admin`
3. **Change the default password immediately** when prompted
4. Generate an authentication token:
   - Go to **My Account** → **Security** → **Generate Tokens**
   - Name: `security-scanner` (or any descriptive name)
   - Type: **Global Analysis Token**
   - Click **Generate** and copy the token

5. Create your `.env.sonar` file:
```bash
# .env.sonar - Local SonarQube configuration
export SONAR_HOST_URL='http://localhost:9000'
export SONAR_TOKEN='your_generated_token_here'
```

#### Option C: SonarQube with Docker Compose

For a more robust local setup with persistent storage:

```yaml
# docker-compose.sonarqube.yml
version: '3.8'
services:
  sonarqube:
    image: sonarqube:lts-community
    container_name: sonarqube
    ports:
      - "9000:9000"
    environment:
      - SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true
    volumes:
      - sonarqube_data:/opt/sonarqube/data
      - sonarqube_logs:/opt/sonarqube/logs
      - sonarqube_extensions:/opt/sonarqube/extensions
    networks:
      - sonarqube-network
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9000/api/system/status"]
      interval: 30s
      timeout: 10s
      retries: 5

volumes:
  sonarqube_data:
  sonarqube_logs:
  sonarqube_extensions:

networks:
  sonarqube-network:
    driver: bridge
```

```bash
# Start SonarQube with Docker Compose
docker-compose -f docker-compose.sonarqube.yml up -d

# Check status
docker-compose -f docker-compose.sonarqube.yml ps

# View logs
docker-compose -f docker-compose.sonarqube.yml logs -f sonarqube

# Stop SonarQube
docker-compose -f docker-compose.sonarqube.yml down
```

#### SonarQube Project Configuration

For projects you want to analyze, create a `sonar-project.properties` file in the project root:

```properties
# sonar-project.properties - Project configuration
sonar.projectKey=your-project-key
sonar.projectName=Your Project Name
sonar.projectVersion=1.0

# Source directories
sonar.sources=src
sonar.tests=src
sonar.test.inclusions=**/*.test.ts,**/*.test.tsx,**/*.spec.ts,**/*.spec.tsx

# Exclusions
sonar.exclusions=**/node_modules/**,**/dist/**,**/coverage/**,**/*.config.*

# Coverage (if using LCOV format)
sonar.javascript.lcov.reportPaths=coverage/lcov.info
sonar.typescript.lcov.reportPaths=coverage/lcov.info

# Language settings
sonar.language=ts
sonar.sourceEncoding=UTF-8
```

> **GitHub Actions**: When using `scan-private-repo.yml` or `scan-public-repo.yml`, the `SONAR_PROJECT_KEY` is automatically derived from `GITHUB_REPOSITORY` (e.g., `owner_repo`) if the `SONAR_PROJECT_KEY` Actions variable is not set. Subdirectory scans append a sanitized directory suffix (e.g., `owner_repo_apps_api`). A `sonar-project.properties` file in the target repo takes priority over auto-derivation.

### 🔧 Other Tool Dependencies

The remaining security tools run entirely in Docker and require no additional setup:

| Tool | Docker Image | Auto-Pulled |
|------|-------------|-------------|
| **TruffleHog** | `dhi.io/trufflehog` | ✅ Yes |
| **ClamAV** | `clamav/clamav` | ✅ Yes |
| **Checkov** | `bridgecrew/checkov` | ✅ Yes |
| **Grype** | `anchore/grype` | ✅ Yes |
| **Trivy** | `dhi/trivy` (with `aquasec/trivy` fallback) | ✅ Yes |
| **Xeol** | `xeol/xeol` | ✅ Yes |
| **Helm** | `alpine/helm` | ✅ Yes |

### ✅ Verify Prerequisites

#### Quick Docker Runtime Check

Use the built-in Docker runtime detection utility to verify your Docker setup:

```bash
# Check Docker runtime and compatibility
./scripts/shell/check-docker-runtime.sh
```

This utility will:
- ✅ Detect which Docker runtime you're using (Docker Desktop, Colima, Rancher Desktop, etc.)
- ✅ Show available Docker contexts and endpoints
- ✅ Test Docker functionality with image pull and container run
- ✅ Display all installed Docker runtimes on your system

#### Manual Verification Script

Alternatively, run this quick verification script to check your setup:

```bash
#!/bin/bash
echo "🔍 Checking prerequisites..."

# Docker
if command -v docker &> /dev/null && docker info &> /dev/null; then
    echo "✅ Docker: $(docker --version)"
else
    echo "❌ Docker: Not installed or not running"
fi

# AWS CLI
if command -v aws &> /dev/null; then
    echo "✅ AWS CLI: $(aws --version 2>&1 | head -1)"
else
    echo "⚠️  AWS CLI: Not installed (required for ECR integration)"
fi

# SonarQube configuration
if [ -f ".env.sonar" ]; then
    echo "✅ SonarQube: .env.sonar file found"
else
    echo "⚠️  SonarQube: .env.sonar not found (Layer 15 will be skipped)"
fi

echo "🎯 Prerequisites check complete!"
```

## 🖥️ Web Dashboard (GUI)

Quartz-Evaluator ships a FastAPI-backed single-page web UI for running scans, browsing results, viewing SBOMs, managing suppressed findings, and analyzing security posture with the Security Score Card.

**Key Features:**
- **Security Score Card**: 6-dimensional weighted scoring (Security, Supply Chain, Code Quality, Compliance, Operational, MOSA) with TRL 1-9 mapping and letter grades. Findings come from the application's latest scan only (earlier findings that are gone are treated as closed out; history feeds the trend, and STIG results come from the last STIG run), and scan type never changes the score; anything never scanned scores 0 rather than being ignored, and IaC misconfigurations and Semgrep SAST findings are scored on their own lighter lines, separate from CVEs; tests/fixtures directories are never scanned or scored (opt in with `include_tests: true` in `.epyon-ignore.yml`). Every dimension lists its evidence (source file, SHA-256, finding IDs), can be downloaded as an evidence package zip, and can be signed off by a named reviewer; a rescore that changes the score invalidates the sign-off
- **STIG History with Evidence Tracking**: View complete evidence timeline, confidence scores, and status change reasoning with visual indicators
- **Interactive Scan Management**: Run scans, browse results, filter findings, and manage suppressions
- **Background scans**: scans keep running when you leave the page; a badge, toast and optional desktop notification report progress and completion. Up to 2 scans run at once by default, the rest queue; change the limit (1–16) under Settings → Scan Concurrency, which overrides `EPYON_MAX_CONCURRENT_SCANS`. Concurrent uploads reserve distinct job IDs while their files are being processed.
- **SBOM & Dependency Analysis**: Interactive tables with sorting, searching, and supply chain verification
- **Metrics Dashboard**: MTTR tracking, vulnerability trends, app monitoring classification, GitHub signals, SLA compliance, and suppression rate tracking
- **Verified STIG evidence**: every `File:` citation in AI evidence is checked against the target repo (file exists, line exists, quoted text matches) with no extra model calls. Failed citations, Not Applicable answers with no stated search, and controls owned by an identity provider, infrastructure or vendor are recorded as `Open` (confidence capped at 60, so never frozen) with the reason in the review record.
- **STIG output format switch**: `EPYON_STIG_FORMAT=legacy|etk` (default `legacy` for CLI/CI runs; scans started from the dashboard default to `etk`) selects the Layer 26 output. `legacy` keeps the original `findings-{app}.md` and `docs/stig-findings.md` PR flow unchanged; `etk` turns on the records, citation verification, publishing and human-review locking described below. Roll back by unsetting it. `scripts/shell/compare-stig-formats.py` compares two scans. See `docs/compliance/STIG_SCANNING_TECHNICAL_REFERENCE.md`.
- **ETK-format STIG records** (with `EPYON_STIG_FORMAT=etk`): Layer 26 also writes `stig-reviews-{slug}/v-xxxxx.md` (one per control) and a `README.md` index in the scan directory, following the ETK `stig-review` record layout (changes that may affect the control, automation recommendation). Without an AI key every record is `Open` with the evidence needed. In CI with a token, `create-stig-pr.sh` publishes them to `docs/stig-reviews/` via a PR (human-reviewed entries are kept and locked on the next scan unless a path they list changed or a file or identifier they cite can no longer be found; those are verified against the code by the model, and a claim that no longer holds re-opens the control as Open). ETK evidence rules are editable in `configuration/stig-policy/etk-rules.md` (override path with `EPYON_STIG_POLICY_FILE`). A target repository can add `.epyon-stig-reference.md` at its root (where to look, known traps, owners of out-of-scope controls) to guide the assessment. In the web UI, Settings → STIG Guidance accepts uploaded organization rules and per-application references for dashboard-started scans (the repository file wins). Assessments also carry optional `owner`, `assessment_method` and `component_statuses` fields, and ETK evidence must cite `path:line`. Existing `stig-results-*.json`, `.md` and `.cklb` outputs are unchanged.
- **Project role overrides and published edits (v3.82.0+)**: `configuration/stig-policy/project-roles.json` sets which project roles are required per control in the roll-up; edits a scan confirmed against the code are published to `docs/stig-reviews/` as human-reviewed entries.
- **Edit a control's assessment (v3.81.0+)**: in the STIG viewer drawer, status, evidence and an optional justification are editable (Check Content and Remediation come from the STIG). Edits are saved per application in `web/data/stig-edits/` and applied by every later scan, which verifies them against the code: a confirmed edit is locked with your text kept as written, a contradicted one stays Open with a note and your edit kept. If the STIG release changes, the edit is not carried over and the control is re-assessed.
- **Add STIG controls to Jira manually**: in the STIG viewer, tick controls (or open one and click **Add to Jira**), pick the Jira board key (MID, SAP, IRIS…), issue type, Epic and an optional tracking ticket, then create. The board is shown and editable for every request, tickets are deduplicated per board, and you stay on the page. Scan-time posting below stays off by default.
- **Projects (v3.79.0+)**: the **Projects** page groups several applications (repositories built by different teams) into one system / ATO boundary. Each project has a name, optional description and Jira board key, and a list of repositories with a role (frontend, backend, infrastructure, other). An application can belong to several projects. Projects are saved in `web/data/projects.json`; each project has a **STIG roll-up** (v3.80.0+) that combines every member repository's latest STIG scan per control: a control is Not a Finding only when all repositories satisfy their part, Open if any is Open, otherwise Evidence needed.
- **Run STIG for selected controls (v3.84.0+)**: check controls in the STIG Findings toolbar (or open one in the drawer) and choose Run STIG. Only those controls are reassessed into a new `stig` scan whose parent is the scan you started from; all other controls are carried forward unchanged and marked "carried forward from" the scan they were assessed in. Locked or high-confidence closed controls ask for an explicit override. From the CLI: `run-stig-assessment.py --only V-222425,V-222426 --carry-from scans/<previous scan>`. Needs the AI endpoint to be reachable.
- **STIG gaps in Jira (opt-in)**: set `EPYON_STIG_JIRA=true` (plus the usual `JIRA_*` environment credentials) and Layer 26 posts one summary comment to the tracking ticket and files one ticket per confirmed Open control, linked to the tracker. The tracker is the key in the record index's "Tracked in Jira by" line, else an open ticket labelled `stig-tracking`; set `EPYON_STIG_JIRA_CREATE_TRACKER=true` to let Quartz-Evaluator create one. Re-runs never duplicate tickets, at most `EPYON_STIG_JIRA_MAX_TICKETS` (default 25) are created per run, and Jira problems never block the scan. Controls that are Not Reviewed, failed citation checks or need owner confirmation are in the comment but get no ticket.
- **Consistent STIG statuses**: the web UI, Score Card and dashboard use the same four statuses and counts. "Not Reviewed" is shown as **Evidence needed** (open until evidence is supplied) and is never folded into Not Applicable; the Score Card counts it as applicable and not passing. The control drawer shows the review record (changes that may affect the control, automation recommendation, verification notes, human-reviewed marker); confidence is secondary. Older scans without record fields still render.
- **ISSO Compliance Summary**: Per-application ISSO compliance report combining STIG controls, severity findings, and suppression data — exportable as a structured document
- **Summary Document Export**: One-click export of AI-generated executive + technical summaries with embedded metrics and ISSO compliance table
- **Local-first AI provider with OpenAI fallback**: Point AI summaries at a locally hosted, OpenAI-compatible LLM (e.g. [Ollama](https://ollama.com) at `http://localhost:11434/v1`) as the primary provider, keeping scan data on-premises. Optionally enable an automatic, one-time retry against the public OpenAI API if the primary endpoint is unreachable — configurable per-deployment in Settings → AI Executive Summary. A **Provider** switch (Auto / Local / OpenAI) in the same panel picks which one summaries and STIG scans use; OpenAI uses `OPENAI_API_KEY` and its own model, and the real key is never sent to a local endpoint. The OpenAI model is picked from a list fetched with your key, and the server reads `.env.local` automatically. Self-hosted endpoints automatically use smaller STIG batches (3 controls, 24 KB of code); tune with `BATCH_SIZE` and `EPYON_STIG_CODE_BYTES`.

### Setup (first time only)

Create a virtual environment (optional but recommended):

```bash
# From the repo root
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
```

> Dependencies are installed automatically when you run `start.sh`, so no manual `pip install` is needed.

### Start the server

```bash
# Option A — convenience script (recommended)
# Installs/updates dependencies automatically, then starts the server
cd web
./start.sh

# Option B — manual uvicorn
source .venv/bin/activate
cd web
pip install -q -r api/requirements.txt
python3 -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --app-dir .

# Option C — hot-reload during development
pip install -q -r api/requirements.txt
python3 -m uvicorn api.main:app --host 127.0.0.1 --port 8000 --app-dir . --reload
```

Then open **http://127.0.0.1:8000** in your browser.

**Editing the UI:** sources live in `web/src/` (ES modules under `lib/`, `components/`, `pages/`, `core/` and `state/`, bundled from `index.js`; styles in `styles/*.css`, ordered by `styles/index.css`) and are built with esbuild into the committed `web/static/app.js` and `app.css`. After editing, run `cd web && npm ci && npm run build` and commit both the source and the bundle. CI runs `npm run check` and fails if the bundle is stale. Running the app, `generate-dashboard.py` and the Docker image need no Node.

### Deploy with Docker

For a containerized deployment (local Docker engine or a remote SSH host), use `scripts/deploy.sh`. It builds `Dockerfile` (FastAPI app + Docker CLI for docker-outside-of-docker scan execution) and runs it via `docker-compose.yml`, mounting the host's container socket so scan layers still run on the host engine.

```bash
./scripts/deploy.sh
```

The script prompts for:
- **Deployment mode** — `local` (runs `docker compose up -d --build` on this machine) or `ssh` (builds an amd64 image, `scp`s it plus `docker-compose.yml`/`.env`/`.epyon-ignore.yml` to a remote host, and swaps the running container)
- **SSH connection details** (ssh mode only) — server IP/hostname, username, and optional SSH key generation/copy

The container listens on **port 8057** by default (override with `EPYON_PORT`) to avoid clashing with other locally-deployed dashboards. `scans/`, `configuration/`, `web/data/`, and `tmp/` (web UI clone workspace) are bind-mounted so scan history, app config, and in-progress clones persist across rebuilds. `HOST_PROJECT_DIR` (defaults to the directory you run `docker compose up` from) tells scan scripts the *host's* absolute path to this checkout — since scan tools run as sibling containers on the host engine, any bind-mount path the container passes to `docker run -v` must be translated from the container's `/app/...` view to this host path (via the `to_host_path()` helper in `scripts/shell/scan-directory-template.sh`) or the sibling container sees an empty directory. If you deploy from a different working directory than the repo root, set `HOST_PROJECT_DIR` explicitly in `.env`.

The web image uses patched Wolfi runtime packages with Python 3.12 and Node 24, and pins npm 12.2.2 for its patched bundled dependencies. Helm 3 and Buildx are rebuilt with Go 1.27.3 and patched networking/archive modules; Buildx's frozen naming utility is retained with its license instead of linking the obsolete Docker daemon module. Builds use distribution-managed pip, smoke-test the CLI tools and run `pip check` against the API/native scanner environment. GitHub-hosted image builds free runner disk space even in quick scans. STIG XML parsing requires `defusedxml` (included in the CLI and web requirements) and rejects DTD declarations and entity expansion regardless of XML encoding. Quartz-Evaluator's own PR scans use the PR's workflow and scanner revision so scanner changes are tested before merging.

> **Why a deployed scan can find fewer/different results than a local (`./epyon.sh`) or GitHub Actions CI run of the same target**: local runs and CI runners execute every scan tool directly against the real filesystem — there's no container indirection, so bind-mount paths are always correct. The deployed web UI is the *only* mode that spawns scan tools as sibling containers via `HOST_PROJECT_DIR`/`to_host_path()` translation, above. Every scan script that shells out to a Docker-based tool (Trivy, Checkov, Safety, Anchore, TruffleHog, ClamAV, Grype, Xeol, Syft's Docker fallback) must apply this translation to its `docker run -v` paths — a script that doesn't will still "succeed" but silently scan an empty/nonexistent directory, producing a false-clean 0-findings result with no error surfaced. If you deploy a build and see a layer report 0 findings that a local/CI run of the same target catches, check that its scan script has been updated to translate its target/output paths through `to_host_path()`. Two other differences to be aware of: the deployed image must have **`jq` installed** (nearly every scan script's own summary/count logic depends on it — without it, tools still write correct results files but their own printed "N found" summary silently falls back to 0), and the **self-assessment fixture specifically** (`tests/fixtures/self-assessment/`, baked into the image at build time) has no host-filesystem equivalent on an SSH-deployed instance, so `run-self-assessment.sh` stages a host-shared copy of it into `tmp/` before scanning — this staging step is unique to the self-assessment harness and doesn't apply to real scan targets, which are always cloned/uploaded into `tmp/` already.
>
> **Two environments scanning the *same* target (e.g. two Web UI deployments, or Web UI vs. GitHub Actions) can still legitimately report very different vulnerability counts** even with no bugs involved, because of real host differences: (1) **Vulnerability database freshness** — Grype/Trivy/Xeol's CVE databases update independently per host; a host that hasn't refreshed its DB in a while under-reports relative to one with a current DB. (2) **Git history depth** — the Web UI and GitHub Actions workflow both now perform a full clone by default (shallow only for HuggingFace targets), so TruffleHog's historical secret scan and Layer 7's git-log confidence scoring see the same history either way.
>
> **Layer 16 "Approved Base Images" baseline scan now auto-discovers each target's real base image by default** — Trivy and Anchore/Grype both resolve the baseline image via the same shared `discover_dockerfile_base_images()` helper (`scripts/shell/scan-directory-template.sh`): if no `PRIMARY_BASELINE_IMAGE`/`APPROVED_BASE_IMAGES` entry is explicitly configured in `configuration/approved-base-images.conf`, they extract the target's own Dockerfile `FROM`-line image(s) — a public image, always pullable without special registry credentials, and genuinely relevant to that repo. `configuration/approved-base-images.conf` no longer ships a `dhi/*` (Docker Hardened Images) default, since those tags require a paid Docker Hub DHI entitlement (`docker login`) that not every environment has — previously, whichever host happened to have that entitlement configured silently got a richer baseline scan than every other host. `anchore/status.json`'s `baseline_image_source` field (`"configured"` vs `"auto-discovered from Dockerfile"`) and the **Environment Notes banner** on the Scan Details page surface which path was used. DHI images remain available opt-in via the named `APPROVED_*` variables in the conf file for orgs that do have that entitlement.
>
> **Phase 0 container image build (`BUILD_ENABLED`) now defaults to `true` everywhere** — Web UI, local CLI (`./epyon.sh` / `run-target-security-scan.sh`), and GitHub Actions all build and scan the target's *actual* container image by default (SLSA provenance + cosign signature evidence, plus routing the real built image into Trivy/Anchore as the baseline). This used to default to `false` on the Web UI (never built at all) and on local CLI (unless `--build-image` was passed), while GitHub Actions defaulted to `true` — meaning Web UI/local scans of a target only ever saw a generic base image or source-only findings, while a GitHub Actions scan of the identical target saw the real OS-package/dependency CVEs baked into the shipped artifact, with no indication a whole scan phase had been silently skipped. Pass `--no-build-image` to the local CLI to opt back out (e.g. no Docker available, or scanning a non-containerized repo); the Web UI skips this phase automatically for `local_model` and `stig` scan types.
>
> **Phase 0 now builds the image it actually finds a `Dockerfile` for, including monorepos, and correctly routes it into Trivy/Anchore as the baseline.** Two related bugs were fixed: (1) `run-build-scan.sh` previously only looked for a Dockerfile at the target's **root**; a repo with only a nested Dockerfile (e.g. `ui/Dockerfile`) silently fell back to a non-container scan, while Trivy/Anchore's separate baseline-discovery logic still found and scanned the *raw, unpatched upstream* base image referenced in that nested Dockerfile (e.g. `alpine:3.23` pulled fresh from Docker Hub) — reporting stale CVEs the real shipped image had already patched via an `apk upgrade`/`apt-get upgrade` layer. Phase 0 now recursively discovers Dockerfiles the same way Trivy/Anchore do; use `DOCKERFILE` (env var) or `--dockerfile PATH` (CLI flag, also exposed as the reusable workflow's `dockerfile_path` input) to pin a specific one when a repo has more than one. (2) Separately, a successful build's `build-summary.json` had **never** recorded `"mode": "container_build"` (only the no-Dockerfile fallback path set a `mode`), so the check that routes a freshly built image into Grype/Trivy/Anchore as `PRIMARY_BASELINE_IMAGE` was effectively dead code for every target repo, monorepo or not — a successful container build never got its own image scanned as the baseline. Both are fixed now: expect baseline scans to reflect your actual built/patched image going forward, which may surface (or clear) findings that previously went unseen.

> **Phase 0 logs in to private ECR registries.** If the Dockerfile references an Amazon ECR host (`<account>.dkr.ecr.<region>.amazonaws.com`), `run-build-scan.sh` logs in before building so local and Web UI scans don't fail with `401 Unauthorized`. It uses `ECR_SCAN_AWS_ACCESS_KEY_ID` / `ECR_SCAN_AWS_SECRET_ACCESS_KEY` if set (same names as the CI secrets), otherwise your AWS CLI credentials. `ECR_REGISTRY` / `ECR_REGION` add or override registries; `SKIP_ECR_LOGIN=true` disables it. Best-effort — never fails the scan. **Web container (docker compose):** set `ECR_REGISTRY`, `ECR_REGION` and `AWS_PROFILE` in `.env`; `~/.aws` is mounted read-only and `scripts/shell/ecr-refresh-loop.sh` logs in at startup and every `ECR_REFRESH_HOURS` (default 6), so no host cron job is needed. **Docker Hub (web container):** set `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (an access token with read access to private repos such as `metrostar/dhi-python`) in `.env`; the container logs in at startup and before the Phase 0 build. `SKIP_DOCKERHUB_LOGIN=true` disables it.

> **Scanning a local project once Quartz-Evaluator is deployed remotely**: the "Run New Scan" form's "Target" field (an absolute path) is resolved against the **server's own filesystem**, not your machine — typing a path from your laptop won't find anything there. Either push the project to a Git remote the server can reach and use the URL field, or use the "Upload archive" toggle (.zip or .tar.gz) to upload the project directly; it's extracted server-side and scanned like a local path.
>
> **Scanning a container image or a local model directory via the Web UI**: use the **Scanning** toggle above the Target field to pick **Container Image** or **Local Model** instead of Project/Repository — each is its own standalone scan with nothing else to configure (no scan type/layer picker), so clicking Run Scan starts it directly. For **Container Image**, the Target field then accepts a registry reference (e.g. `ghcr.io/org/app:tag`, pulled server-side) or an `https://` URL to an image tarball (downloaded server-side); for an image that only exists on your own machine (not yet pushed to a registry), `docker save -o image.tar name:tag` it and use the **"Upload image tarball"** toggle instead — same remote-deployment caveat as local project paths applies to a locally-typed tarball path or image name/tag. For **Local Model**, the Target field takes an absolute directory path containing model weight files (`.pkl`, `.pt`, `.safetensors`, etc.) and card metadata, and runs only Layers 20–21 (Model File Analysis + Model Card Compliance); use **"Upload model archive"** for a directory that only exists on your own machine.

```bash
# Manual equivalent (local only)
docker compose up -d --build
```

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `HOST` | `127.0.0.1` | Bind address for `start.sh` |
| `PORT` | `8000` | Port for `start.sh` |
| `EPYON_SCANS_DIR` | `../scans` (relative to `web/`) | Directory where scan results are stored |
| `EPYON_SCAN_RETENTION_DAYS` | `90` | Days a raw scan folder is kept on disk before being archived (tar+gzip into `web/data/epyon.db`) and deleted. See [Scan Storage & Retention](#️-scan-storage--retention). |
| `EPYON_SCAN_RESTORE_HOURS` | `24` | Hours an archived scan's raw files stay restored to disk after `POST /api/scans/{id}/restore`. |
| `EPYON_MAX_UPLOAD_MB` | `500` | Max size of a `.zip` or tarball uploaded via "Run New Scan" → "Upload archive" (`POST /api/scans/upload`), or an image tarball uploaded via "Upload image tarball" (`POST /api/scans/upload-image`). |
| `EPYON_MAX_UPLOAD_UNZIPPED_MB` | `2048` | Max total uncompressed size of an uploaded `.zip`'s contents (decompression-bomb guard). |
| `OPENAI_API_KEY` | *(optional)* | Only needed to use the public OpenAI API, which is **opt-in** (Settings provider "OpenAI", `EPYON_AI_PROVIDER=openai`, or an `api.openai.com` base URL). Also powers the optional OpenAI fallback when a self-hosted primary is configured — see below. Never sent to the local default endpoint. |
| `EPYON_AI_PROVIDER` | *(unset)* | Set to `openai` to use the public OpenAI API when no base URL is set. Unset = local endpoint. |
| `OPENAI_BASE_URL` | `http://localhost:11434/v1` | Primary AI endpoint (OpenAI-compatible) — defaults to a locally hosted [Ollama](https://ollama.com) instance. |
| `OPENAI_BASE_URL_DOCKER` | *(optional)* | Primary AI endpoint for Docker Compose. For Ollama running on the Docker host, use `http://host.docker.internal:11435/v1`. |
| `OPENAI_MODEL` | `gemma4-31b-q8-128k:2026-09-03` | Primary model when not set via Settings. |
| `OPENAI_FALLBACK_MODEL` | `gpt-4o-mini` | OpenAI model used for the secondary/fallback call when not set via Settings. |
| `NVD_API_KEY` | *(optional)* | NVD API key for CVSS enrichment (50 req/30s vs 5 req/30s unauthenticated). Get one at [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key). Also configurable via web UI Settings page. |
| **Anchore/Grype Auto-Detection (v3.9.0+)** |||
| *(auto)* | *(inspects images)* | **Automatically detects**: architecture (ARM64/AMD64), base OS (Alpine/Debian/Ubuntu), runtime (Node.js/Python/Go/Java), and excludes build-stage dependencies. No configuration needed for GitHub Actions. |
| **Anchore Manual Overrides (optional)** |||
| `ANCHORE_PLATFORM` | Auto-detected | Override platform: `linux/amd64`, `linux/arm64`, `linux/aarch64` |
| `ANCHORE_EXCLUDE_TYPES` | Auto-configured | Override exclusions (comma-separated): `python,go,java,ruby` |
| `ANCHORE_SHOW_DISTRO` | `true` | Log detected OS/distro after each scan for debugging false positives |
| `ANCHORE_SKIP_BUILD` | `false` | Skip `docker compose build`, pull images from registry instead |
| **Anchore Policy Evaluation (v3.25.0+)** |||
| `ANCHORE_POLICY_MAX_CRITICAL` | `0` | Critical CVEs allowed before the policy gate (`anchore-policy-evaluation.json`) reports `stop` |
| `ANCHORE_POLICY_MAX_HIGH` | `5` | High CVEs allowed before the policy gate reports `warn` |

**Cross-application finding search (v3.44.1+):** `GET /api/findings/search?q=CVE-2024-0001` returns every monitored application whose latest scan contains that CVE/advisory ID. Add `field=package` to match a package name instead, and `include_history=true` to search every scan in the 35-day window. Searches reuse a per-scan index that is rebuilt only when a scan changes; its hit/miss counts appear in `GET /api/metrics/cache`. `q` is required and must be 3–100 characters (letters, digits, `. _ : @ / + -`); invalid or missing parameters return a generic `400`. Results include severity, tools, package/fixed version, suppression state and any linked Jira issue. The Overview page exposes this as a search box (v3.45.0+); activating a result opens that scan's matching package finding, where **Add to Jira** is available. Select findings with the checkboxes (v3.46.0+) and choose **Create Jira tickets** to ticket a CVE in every affected application at once: each application's Jira project key is shown and editable before confirming, already-ticketed, suppressed and unconfigured applications are skipped, and a per-application summary reports created, existing, failed and skipped counts.

**SBOM package search:** `GET /api/sbom/search?q=log4j` returns every monitored application whose latest SBOM contains a package whose name contains `q` (or whose purl equals it), with exact matches first. The Overview page has a matching **Search SBOMs across applications** section next to the CVE search.

> **Note:** The scans displayed in the UI are read from the `scans/` directory at the repo root by default. Point `EPYON_SCANS_DIR` to a different path if your results live elsewhere.
>
> **Anchore v3.9.0+:** The scanner **automatically detects** image characteristics (OS, architecture, runtime) and prevents false positives without manual configuration. Manual overrides (`ANCHORE_*` env vars) are only needed for special cases. See **[docs/scanning/ANCHORE_CONFIGURATION_GUIDE.md](docs/scanning/ANCHORE_CONFIGURATION_GUIDE.md)** for details.

---

## 🤖 GitHub Actions Integration

**Use Quartz-Evaluator as a GitHub Action to automatically scan repositories!**

**Pin a release (v3.47.0+):** Quartz-Evaluator is released as git tags with generated notes, a source archive, a CycloneDX SBOM and SHA-256 checksums on the [GitHub Releases](https://github.com/MetroStar/epyon/releases) page. Referencing the reusable workflow by tag (`.../epyon-scan.yml@vX.Y.Z`) or commit SHA pins the workflow definition. Starting with v3.56.2, also set `with.scanner_ref` to a scanner tag or commit SHA to pin the implementation independently. It defaults to `main` for backward compatibility; pinning only the workflow does not pin the scanner. Maintainer steps, checksum verification and pull request release-notes rules are in [docs/releases/RELEASE_CHECKLIST.md](docs/releases/RELEASE_CHECKLIST.md).

### 🔔 Real-Time Webhook Notifications (Barbatos Integration)

Quartz-Evaluator supports **real-time progress notifications** to management UIs like Barbatos during GitHub Actions scans.

**For Target Repositories:**

1. **Copy the webhook-enabled workflow template:**
   ```bash
   curl -o .github/workflows/security-scan.yml \
     https://raw.githubusercontent.com/MetroStar/epyon/main/.github/workflows/security-scan-template.yml
   ```

2. **Validate your workflow:**
   ```bash
   curl -sSL https://raw.githubusercontent.com/MetroStar/epyon/main/validate-target-repo-workflow.sh | bash
   ```

3. **Barbatos will automatically send webhooks** when triggering scans.

**Quick Check:**
- ✅ Workflow accepts `epyon_callback_url` input
- ✅ Workflow forwards input to reusable Quartz-Evaluator workflow  
- ✅ GitHub Actions logs show: `🔔 Webhook notifications enabled`

See [Target Repository Setup Guide](.github/TARGET_REPO_SETUP.md) and [Webhook Integration Guide](docs/integrations/WEBHOOK_INTEGRATION_GUIDE.md) for details.

### 🎟️ Jira Ticket Creation

Quartz-Evaluator uses a manual review queue by default so scans do not create unwanted Jira tickets. Open a scan, select **Jira Review**, filter or inspect the findings, select individual findings or use the bulk controls, and then choose **Create Jira Tickets**. To ticket a single finding without leaving the scan page, click it to open the detail pane and choose **Add to Jira**; it uses the same ticket type / Epic / triage-note modal.

**Web service environment:**

| Variable | Value |
|--------|-------|
| `JIRA_BASE_URL` | `https://yourcompany.atlassian.net` |
| `JIRA_USER_EMAIL` | Email tied to your Jira API token |
| `JIRA_API_TOKEN` | [Jira Cloud personal API token](https://id.atlassian.com/manage-profile/security/api-tokens) |
| `JIRA_PROJECT_KEY` | Project key in uppercase (e.g. `SAP`, `SEC`) |

**Behavior:**
- Vulnerabilities, IaC findings, secrets, and ML/AI findings can be reviewed and ticketed.
- Each ticket body includes **CVE Details** (CVE/advisory ID as a link, severity, CVSS score and vector, affected package and version, fixed version or "no fix available"), **Acceptance Criteria** (Given/When/Then checks for remediation), and a **Definition of Done** checklist (fix merged, re-scan clean, ticket linked to the fixing PR). Findings with no CVE/advisory ID say so explicitly instead of leaving the section blank.
- Each application can use a different Jira project key. Set it in that scan's **Jira Review** screen; the key in Settings is the fallback for applications without an override.
- Suppressed findings remain visible but cannot be selected until their suppression is removed.
- Each selected finding creates one Jira issue. Stable fingerprints prevent duplicate issues across retries and scans.
- Remediated tracked findings close automatically; recurring findings reopen their existing issue.
- Ticket creation is unavailable if `JIRA_*` credentials are not configured.

The reusable GitHub Actions workflow never creates Jira tickets. New tickets can only be created by a user from **Jira Review**. Automatic reconciliation is limited to closing remediated tracked tickets and reopening those tickets if their findings recur.

**Epic assignment (per scan):** clicking **Create Jira Tickets** on the Jira Review screen opens a modal to assign every ticket in that batch to a Jira Epic. Quartz-Evaluator first shows the project's existing Epics (queried live from Jira) so you can reuse one instead of creating a duplicate. If none fit, quick-create buttons offer **Quartz-Evaluator Critical / High / Medium / Low**, or you can type a custom Epic name; Quartz-Evaluator creates it in Jira on demand and links every ticket in the batch to it. Leaving the picker empty creates tickets unassigned.

**Triage note (per scan):** the same modal has an optional "Triage note" field — enter your name and Quartz-Evaluator posts a Jira comment on every newly created ticket in that batch: `Triaged and added by: <name> on: <date>` (the date is filled in automatically). Leaving it blank creates tickets with no extra comment. Tickets that already existed are never touched.

**Deleted-ticket reassignment:** if a tracked Jira issue is deleted out-of-band (in Jira, not Quartz-Evaluator), the next post-scan sync or manual **Jira Review** sync detects the missing issue and recreates it — re-linked to the same Epic it had, using the finding details captured when the original ticket was created — so the finding stays tracked without creating a duplicate history. You can also trigger this check on demand with **Check for Deleted Tickets** on the Jira Review screen.

### Integration Secrets

Jira, GitHub, OpenAI, and NVD credentials are environment-only. The Settings page never accepts them, API responses never return token hints, and JSON preference files contain no credentials.

For local development, copy `.env.local.example` to `.env.local`, set the required variables, then use `./start-epyon`. The file is gitignored and the launcher changes its permissions to `600`.

```bash
export JIRA_API_TOKEN=your-atlassian-token
export GH_PAT=your-github-pat
export OPENAI_API_KEY=your-openai-key
export NVD_API_KEY=your-nvd-key
```

For a web service started by GitHub Actions, inject repository or organization secrets into the process environment:

```yaml
env:
  JIRA_API_TOKEN: ${{ secrets.JIRA_API_TOKEN }}
  GH_PAT: ${{ secrets.EPYON_GH_PAT }}
  OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
  NVD_API_KEY: ${{ secrets.NVD_API_KEY }}
```

GitHub Secrets are write-only: Quartz-Evaluator cannot fetch their values through the GitHub API. The workflow, container platform, or service manager must inject them when starting the server. `GITHUB_TOKEN` takes precedence over `GH_PAT` when both are set.

### Quick Start - Scan Any Repository

1. **Go to your Quartz-Evaluator repository** on GitHub: `https://github.com/MetroStar/epyon`
2. **Click the "Actions" tab** at the top
3. **Select "Scan External Repository"** from the left sidebar
4. **Click "Run workflow"** (green button on the right)
5. **Enter the repository URL** you want to scan (e.g., `https://github.com/owner/repo.git`)
6. **Optional: Enter subdirectory path** to scan only part of a monorepo (e.g., `apps/api`)
7. **Select scan mode**:
   - **quick** - Fast scan (~2-4 minutes) ⚡
   - **full** - Complete analysis (~10-20 minutes) 🔍
   - **nightly** - All default layers without STIG, for scheduled runs 🌙
   - **stig** - STIG-only assessment (Layer 26) 📋
8. **Click "Run workflow"** to start
9. **View results**:
   - Click on the workflow run
   - Click **"Summary"** in the left sidebar
   - Scroll down to **"Artifacts"** section
   - Download the ZIP file with all reports

### Automated Scan Mode Defaults

`scan-private-repo.yml` uses fixed automated defaults:

| Trigger | Scan Mode | Approx. Time |
|---------|-----------|-------------|
| `pull_request` (opened/synchronize/reopened/ready_for_review, non-draft) | `quick` | 2–4 min |
| `push` (post-merge) | `full` | 10–20 min |
| `schedule` | `full` | 10–20 min |
| `workflow_dispatch` | your choice | varies |

This gives fast PR feedback and deeper security checks after merge. Quick mode automatically skips ClamAV, NVD enrichment, Checkov, and Xeol image pre-pulls. Draft pull requests are skipped — the scan runs automatically once the PR is marked "Ready for review" or receives a new push.

### Garak (LLM) Workflow Inputs

The manual workflows expose Garak configuration fields directly in the Actions UI.

For `scan-private-repo.yml` and `scan-public-repo.yml`:

- `garak_target_type` (dropdown): `openai`, `test`, `huggingface`, `ollama`, `litellm`
- `garak_target_name` (dropdown): includes `gpt-4o-mini`, `gpt-4.1-mini`, and test presets
- `garak_target_name_custom` (text): optional override for any custom model name
- `garak_probes` (dropdown): includes `promptinject`, `dan`, `encoding`, `xss`, `all`

Production defaults are set to:

- `garak_target_type: openai`
- `garak_target_name: gpt-4o-mini`
- `garak_probes: promptinject`

### Garak API Key Requirements

For production Garak runs against OpenAI models, configure this GitHub Actions secret:

- `OPENAI_API_KEY`

Optional (only if using Anthropic-backed targets):

- `ANTHROPIC_API_KEY`

Without required provider keys, the Garak step runs but will not produce real target results.

### Scan a Specific PR or Branch (Manual)

When running `scan-private-repo.yml` or `scan-public-repo.yml` manually (`workflow_dispatch`), you can target a specific PR or branch:

- **PR scan**: set `pr_number` (example: `123`)
- **Branch/tag/commit scan**: set `target_ref` (examples: `feature/my-branch`, `refs/heads/main`, commit SHA)
- If both are provided, `pr_number` takes precedence

> For `scan-public-repo.yml`, PR targeting (`pr_number`) is intended for GitHub-hosted repositories.

Examples:

```text
pr_number: 123
target_ref: (empty)
```

```text
pr_number: (empty)
target_ref: feature/security-hardening
```

### Scan Specific Directories (Monorepos)

Quartz-Evaluator supports scanning specific subdirectories within repositories:

**Examples:**
```yaml
# Scan only the API directory in a monorepo
Repository: https://github.com/MetroStar/sapphire.git
Subdirectory: apps/sapphire-splunk/sapphire-ai-api

# Scan specific microservice
Repository: https://github.com/company/monorepo.git
Subdirectory: services/auth-service

# Leave subdirectory empty to scan entire repository
Repository: https://github.com/company/app.git
Subdirectory: (empty)
```

**Benefits:**
- 🚀 **Faster**: Only downloads needed files (sparse-checkout)
- 💾 **Less storage**: Doesn't clone entire monorepo
- 🎯 **Focused results**: Security findings for specific component
- 📊 **Better reports**: Scan name uses subdirectory (e.g., `sapphire-ai-api_user_2026-02-06`)

### Scan Integrity and Verification

Every scan automatically generates a **cryptographic manifest** for tamper detection and audit trails:

**Automatic Features:**
- 🔐 **SHA-256 hashes** of all report files
- 👤 **Attribution**: User, hostname, timestamp
- 📌 **Reproducibility**: Tool versions, git commit SHA
- ✅ **Verification**: Detect if reports are modified
- 📋 **STIG compliance**: AU-10, SI-7, AC-16 evidence

**Verify scan integrity:**
```bash
# Verify a scan hasn't been tampered with
./scripts/shell/verify-scan-manifest.sh scans/<scan_id>

# View manifest summary
cat scans/<scan_id>/manifest-summary.txt
```

**Exit codes for CI/CD:**
- `0` - All files verified (✅ Pass)
- `1` - Tampering detected (❌ Fail)
- `2` - Files missing (⚠️ Warning)

See [Scan Manifest Guide](docs/scanning/SCAN_MANIFEST_GUIDE.md) for complete details.

### Add to Your Own Repository

Want automatic scanning on every push and PR?

#### Option A — npm (recommended)

```bash
npm install github:MetroStar/epyon --save-dev
```

The postinstall script automatically writes `.github/workflows/scan-private-repo.yml` into your project. Re-running `npm install` or `npm update` always pulls the latest workflow.

Then commit and push:
```bash
git add .github/workflows/scan-private-repo.yml
git commit -m "Add Epyon security scanning"
git push
```

#### Option B — pip (Python)

```bash
pip install git+https://github.com/MetroStar/epyon.git
# or if published to PyPI:
# pip install epyon-scanner
```

Install the workflow into your repository:
```bash
epyon install-workflow
```

Then commit and push:
```bash
git add .github/workflows/scan-private-repo.yml
git commit -m "Add Epyon security scanning"
git push
```

**Additional pip commands:**
```bash
# Run a local scan
epyon scan --target /path/to/app --mode full

# Start the web UI
epyon web

# Or use the standalone web command
epyon-web --port 8000 --reload
```

#### Option C — curl

```bash
# In your repository directory
mkdir -p .github/workflows
curl -o .github/workflows/scan-private-repo.yml \
  https://raw.githubusercontent.com/MetroStar/epyon/main/.github/workflows/scan-private-repo.yml
```

Then commit and push:
```bash
git add .github/workflows/scan-private-repo.yml
git commit -m "Add Epyon security scanning"
git push
```

#### Required secrets (all options)

Configure these in your GitHub repo **Settings → Secrets and variables → Actions**:

| Secret or input | Required | Purpose |
|--------|----------|---------|
| `SONAR_TOKEN` + `SONAR_HOST_URL` | Optional | Enables SonarQube layer |
| `JIRA_BASE_URL` + `JIRA_USER_EMAIL` + `JIRA_API_TOKEN` + `JIRA_PROJECT_KEY` | Optional | Supplies Jira settings to an Quartz-Evaluator web service started by the job; scan workflows do not create Jira tickets |
| `OPENAI_API_KEY` | Optional | Enables Garak LLM probing + STIG assessment |
| `DOCKERHUB_USERNAME` + `DOCKERHUB_TOKEN` | Optional | Authenticates Docker Hub pulls (free account [access token](https://docs.docker.com/security/for-developers/access-tokens/), not your password), raising the anonymous pull rate limit from 100 to 200 pulls/6h — recommended for scheduled/nightly scans, which share GitHub's runner IP pool and hit that limit far more often than Web UI/local scans. See [Approved Base Images](#-approved-base-images). |
| `ecr_role_to_assume` input | Optional | GitHub OIDC role ARN with pull-only access to the private ECR registry. Takes precedence over access-key secrets; the caller job must grant `id-token: write`. |
| `ECR_SCAN_AWS_ACCESS_KEY_ID` + `ECR_SCAN_AWS_SECRET_ACCESS_KEY` | Optional | Pull-only IAM user keys for scanning images in a private Amazon ECR registry. Used when the caller sets `ecr_registry` and `ecr_region` but does not set `ecr_role_to_assume`; see [Scanning a private Amazon ECR registry](#scanning-a-private-amazon-ecr-registry). |

##### GitHub token and PAT permissions

A personal access token (PAT) is optional. The workflow uses `secrets.GH_TOKEN || github.token`, so the built-in `GITHUB_TOKEN` is used unless you add a `GH_TOKEN` secret.

| Scenario | Token | Permissions |
|---|---|---|
| Scan the repository the workflow runs in | Built-in `GITHUB_TOKEN` | Caller job `permissions:` (see the ECR example below) (`contents: read`, `actions: read`, `pull-requests: write`, `issues: write`, `security-events: write`, `id-token: write`) |
| Scan a different or private repository (`repository_url`) | PAT in the `GH_TOKEN` secret | Fine-grained: select the target repositories with **Contents: Read** and **Metadata: Read**. Classic: `repo` |
| Post PR comments on that other repository | PAT in `GH_TOKEN` | Add **Pull requests: Read and write** |
| STIG PR automation (`create-stig-pr.sh`) | `GITHUB_TOKEN` or `GH_PAT` | **Contents: Read and write** and **Pull requests: Read and write** (classic: `repo`). Without a token the step is skipped and never blocks the scan |
| Web UI GitHub metrics sync | `GITHUB_TOKEN` or `GH_PAT` in the server environment | Read access to the tracked repositories (Contents, Pull requests, Issues) |

Scans never need the `workflow` scope; it is only required to push changes to `.github/workflows/`. Prefer a fine-grained PAT limited to the repositories you scan, with an expiry, stored only as a repository or organization secret.

##### Scanning a private Amazon ECR registry

ECR does not allow anonymous pulls, so scans of private ECR images need a login. Set the optional `ecr_registry` and `ecr_region` inputs and choose one authentication method: provide `ecr_role_to_assume` with `id-token: write` on the caller job, or configure the two `ECR_SCAN_AWS_*` secrets. OIDC is preferred; the workflow uses the role when set and otherwise falls back to access keys. It then runs `aws-actions/configure-aws-credentials` and `aws-actions/amazon-ecr-login` before image scans. Callers that do not set `ecr_registry` skip both steps.

```yaml
jobs:
  scan:
    permissions:
      contents: read
      actions: read
      pull-requests: write
      security-events: write
      issues: write
      id-token: write
    uses: MetroStar/epyon/.github/workflows/epyon-scan.yml@main
    with:
      ecr_registry: 123456789012.dkr.ecr.us-gov-east-1.amazonaws.com
      ecr_region: us-gov-east-1
      ecr_role_to_assume: arn:aws:iam::123456789012:role/epyon-private-ecr-pull
    secrets: inherit
```

Archived Keycloak scan reports retain all their JSON data in line-separated form so credential regexes do not span unrelated fields.

Shipped workflow callers forward only Quartz-Evaluator's declared secrets, rather than every repository secret (including unrelated deploy keys). For custom callers, pass only the secrets your scan needs instead of `secrets: inherit`. All are optional:

```yaml
    secrets:
      ECR_SCAN_AWS_ACCESS_KEY_ID: ${{ secrets.ECR_SCAN_AWS_ACCESS_KEY_ID }}
      ECR_SCAN_AWS_SECRET_ACCESS_KEY: ${{ secrets.ECR_SCAN_AWS_SECRET_ACCESS_KEY }}
      DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}
      DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}
```

Declared secrets: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `JIRA_BASE_URL`, `JIRA_USER_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY`, `GH_TOKEN`, `COSIGN_KEY`, `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`, `SONAR_HOST_URL`, `SONAR_TOKEN`, `NVD_API_KEY`, `ECR_SCAN_AWS_ACCESS_KEY_ID`, `ECR_SCAN_AWS_SECRET_ACCESS_KEY`.

Use a pull-only IAM user limited to the repositories you scan (`ecr:GetAuthorizationToken`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`, `ecr:BatchCheckLayerAvailability`), never deploy credentials.

Once configured, Quartz-Evaluator will automatically:
   - ✅ Scan every push to `main` or `develop`
   - ✅ Scan all pull requests
   - ✅ Run daily security scans at 2 AM UTC
   - ✅ Comment on PRs with findings
   - ✅ Fail builds on critical vulnerabilities

**How it works:**
The workflow checks out both your repository and Quartz-Evaluator, then runs Quartz-Evaluator's scanners against your code. No need to install anything in your repo!

### What You Get

**📦 Artifacts (downloadable):**
- Interactive HTML dashboard with executive + technical summaries
- ISSO compliance summary document (exportable)
- Individual tool reports (HTML, Markdown, CSV)
- Raw JSON data
- Complete SBOM

**📊 In Pull Requests:**
- Automated security comments
- Severity summary
- Links to detailed reports

**⚡ Fast Feedback:**
- Quick mode: 2-5 minutes
- Full mode: 10-20 minutes
- Runs in parallel with your CI/CD

👉 **Full documentation**: [.github/README.md](.github/README.md)

## 🏗️ Architecture Components

### 🐳 Approved Base Images

Quartz-Evaluator's Layer 16 "Approved Base Images" baseline scan defaults to **auto-discovering each target's own Dockerfile `FROM`-line image** — a public, always-pullable image that's genuinely relevant to that repo, resolved via a shared helper (`discover_dockerfile_base_images()`) used by both Trivy and Anchore/Grype so the two tools agree on the same baseline. Only the **final build stage** of each Dockerfile is scanned; throwaway multi-stage builder images (e.g. `FROM golang:1.24-alpine AS builder`) that never ship in the deployed artifact are skipped, and `FROM <stage-name>` references are resolved back to the real external image that stage was built from.

Images referenced by `image:` in Kubernetes manifests and Compose files (any `*.yaml`/`*.yml` containing `apiVersion:` or `services:`, excluding `.github/`, tests and `.epyon-ignore.yml` paths) are added to the same list via `discover_manifest_images()`, after the Dockerfile images. Templated values (`{{ }}`, `$VAR`) are skipped.

**Why not a fixed default image?** A single hardcoded default (previously `dhi/caddy:latest`, a Docker Hardened Images tag) is both **gated** — DHI images require a paid Docker Hub entitlement (`docker login`), so hosts without it silently got zero baseline findings while authenticated hosts got a full batch — and **semantically irrelevant** to most repos (comparing a Caddy web-server image against an unrelated Python/Node/Go application isn't a meaningful baseline). Auto-discovery avoids both problems and keeps results consistent across local/CI/deployed environments.

**Opting into Docker Hardened Images:** orgs with a DHI entitlement can still pin a fixed baseline by uncommenting `PRIMARY_BASELINE_IMAGE` in [configuration/approved-base-images.conf](configuration/approved-base-images.conf), or populating `APPROVED_BASE_IMAGES[]` with any combination of the pre-defined `APPROVED_*` variables (`dhi/caddy`, `dhi/node`, `dhi/nginx`, `dhi/httpd`, `dhi/python`, etc.) or `bitnami/*` images already catalogued in that file.

**More Info:** [Docker Hardened Images Catalog](https://hub.docker.com/hardened-images/catalog)

**Nightly GitHub Actions scans hitting Docker Hub pull failures?** GitHub-hosted runners share a small pool of egress IPs across every concurrent Actions job on GitHub, which routinely exhausts Docker Hub's anonymous-pull rate limit (100 pulls/6h *per IP*, shared by every other GitHub Actions job hitting that same IP at that moment) — this is why pull failures show up overwhelmingly on scheduled nightly workflow runs and rarely on Web UI/local scans from a single, non-shared IP. Each scan already pulls 5-8 Docker Hub tool images (Grype, TruffleHog, Syft, ClamAV, Checkov, Xeol) before it even reaches a target repo's own base images. Set `DOCKERHUB_USERNAME` + `DOCKERHUB_TOKEN` (a free Docker Hub account's [access token](https://docs.docker.com/security/for-developers/access-tokens/), not your password) as repo/org secrets — the reusable workflow's **Docker Hub Login** step authenticates automatically when both are present, raising the limit to 200 pulls/6h for that account. This is optional and soft-fails (falls back to anonymous pulls) if not configured.

---

### Current Security Layers (see [`docs/scanning/SCAN_MATRIX.md`](docs/scanning/SCAN_MATRIX.md) for per-mode coverage):

1. **� SBOM Generation** - Complete Software Bill of Materials with Syft (CycloneDX + SPDX)
2. **🔍 TruffleHog** - Multi-target secret detection with filesystem, container, and registry scanning, plus custom detectors for hardcoded passwords and secret keys
3. **📊 SonarQube** - Code quality analysis with test coverage metrics
4. **🦠 ClamAV** - Enterprise antivirus scanning with real-time virus definition updates
5. **⚓ Helm** - Kubernetes chart validation, linting, and packaging
6. **🔒 Checkov** - Infrastructure as Code security scanning (Terraform, Kubernetes, Docker)
7. **🐳 Trivy** - Comprehensive security scanner for containers, filesystems, and Kubernetes
8. **🎯 Grype** - Advanced vulnerability scanning with SBOM generation and multi-format support
9. **🐍 pip-audit** - Direct Python dependency CVE scanning from dependency files
9a. **📦 npm audit** - Node.js dependency CVEs, even for projects with no lockfile (resolved in a temp copy)
9b. **🔎 Semgrep** - SAST for SQL/command injection, hardcoded secrets and insecure crypto/JWT usage
10. **🛡️ Safety** - Python vulnerability scanning with OSV-backed advisory coverage
11. **⏰ Xeol** - End-of-Life software detection for proactive dependency management (falls back to direct endoflife.date lookups of Dockerfile/compose images and SBOM runtimes when the Xeol database host is unreachable)
12. **⚓ Anchore** - Deep container and software composition analysis
13. **🔍 API Discovery** - Automatic API endpoint detection (OpenAPI, Express, Flask, Django, Next.js App Router)
14. **🤖 Garak** - LLM vulnerability probing and red-team style safety testing
15. **🌐 Network Discovery** - Port, protocol, and service enumeration from config files and manifests
16. **🥒 PickleScan** - ML model serialization safety scanning (`.pkl`, `.pt`, `.bin`, `.h5`, `.ckpt`, etc.)
17. **📄 Model Card Compliance** - HuggingFace model card validation against documentation standards
18. **📋 STIG Compliance** - AI-assisted DISA STIG assessment (Layer 26; `full`/`stig` modes)
19. **🔗 Model Provenance** - Blocklist, typosquatting and signature checks for ML models (Layer 22)
20. **🏗️ Inference Environment Security** - Dockerfile/Compose/Kubernetes misconfiguration checks for inference stacks (Layer 23)
21. **🧪 ML Runtime Analysis** - Sandboxed model-loading behaviour analysis (Layer 24; opt-in with `RUN_ML_RUNTIME=true`)
22. **🧬 Compromised Source Detection** - Package-manager config and source cross-checks (Layer 7)
24. **🛂 Agent Preflight** - Advisory policy checks before agent-assisted web testing: authorization policy, allowed targets/actions, credentials in the environment, `.env` files, CODEOWNERS and branch protection; opt-in via `RUN_AGENT_PREFLIGHT=true` (Layer 27, see `docs/scanning/AGENT_PREFLIGHT.md`)
23. **🔐 PQC Readiness** - Cryptographic inventory and quantum-vulnerable algorithm detection with a CycloneDX CBOM (Layer 19)

The numbered list above is feature order; layer numbers in parentheses and in the scan matrix are the canonical IDs, and the highest is 21.

### 🌐 Multi-Feed CVE Enrichment

**International Vulnerability Feed Coverage:**

Quartz-Evaluator enriches CVE findings from **seven global vulnerability feeds** for comprehensive security intelligence:

| Feed | Coverage | Status |
|------|----------|--------|
| **NVD** (NIST) | CVSS scores, CWE IDs, CPEs | ✅ Active |
| **CISA KEV** | Known exploited vulnerabilities | ✅ Active |
| **OSV.dev** | Open source packages (npm, PyPI, Go, Maven, RubyGems, etc.) | ✅ Active |
| **GitHub Security Advisories** | OSS ecosystem advisories with patch info | ✅ Active |
| **JVN** (Japan) | Japanese vulnerability database with international coverage | ✅ Active |
| **GitLab Advisory Database** | Git-backed OSS advisories | 🚧 Planned |
| **EUVD** (ENISA) | European Vulnerability Database | 🚧 Planned |

**Features:**
- Automatic enrichment during scans (configurable limit: 50 CVEs per scan)
- 24-hour caching to minimize API calls
- Feed-specific data: OSV summaries, GHSA severity/patch versions, JVN references
- Graceful degradation when feeds unavailable

**Configuration:** See [Multi-Feed CVE Enrichment Guide](docs/scanning/MULTI_FEED_CVE_ENRICHMENT.md)


### Quality Assurance

**✅ Comprehensive Test Coverage:**
- **789 automated tests** across 50 test files (100% pass rate)
- **48 shell scripts** fully covered with unit tests
- **BATS** (Bash Automated Testing System) framework
- Validates scanner integration, orchestration, dashboards, exports, and utilities

**✅ Fixed Critical Bugs:**
- **CVE GHSA-5xr6-xhww-33m4**: Updated artifact download action (v3→v6)
- **API Discovery**: Fixed duplicate `fi` syntax error breaking Next.js detection
- **Checkov Parsing**: Fixed array format handling in dashboard generation
- **Safety Artifact Upload**: Fixed self-referential symlink loop causing GitHub Actions `upload-artifact` `ELOOP` failures
- **Python CVE Layer Reliability**: CI now installs `pip-audit` and `safety` explicitly so dependency CVEs are detected and rendered into dashboards consistently
- **ML Dependency Fixtures**: pip-audit fixtures use supported package versions; adversarial typosquatting detection remains covered through mock scanner results rather than unsafe package declarations
- **Athena Parity Improvements**: pip-audit scanner now uses OSV-backed compatible CLI flags for v2.10+, writes parser-compatible `scan_results` output, and adds resolved environment auditing to catch transitive CVEs not visible from raw requirements files alone
- **Dashboard corruption from CVE descriptions**: Fixed `generate-dashboard.py` to escape `</script>` sequences in embedded scan JSON so long/complex CVE descriptions (e.g. DOMPurify disclosures) can no longer break the stakeholder dashboard

**✅ Baseline Scanning:**
- Auto-discovers and scans each target's actual Dockerfile base image (public, no gated registry access required) — see [Approved Base Images](#-approved-base-images)
- Automated comparison with previous scans
- Detects scanner drift and tool consistency issues
- Scheduled runs every 89 days to maintain artifact retention

**✅ Cross-Layer Self-Assessment (Scanner Validation):**
- `scripts/shell/run-self-assessment.sh` runs a real full (26-layer) scan against a synthetic, intentionally-vulnerable fixture (`tests/fixtures/self-assessment/`) with known planted findings, then `scripts/shell/compare-self-assessment.py` checks that each layer actually detected what it should have — proving the scanners work, not just that they didn't crash.
- Layers that can't be deterministically planted in a static fixture (e.g. SonarQube requires a live server, ClamAV is often preempted by desktop antivirus) are reported as `not_validated` / `environment_limited` with an explanation, never a false pass.
- Runnable via CI (`.github/workflows/self-assessment.yml`) or on demand from the Web Dashboard's **Performance** page via the **"▶ Run Self-Diagnostic"** button, which streams live progress and refreshes a per-layer pass/fail/skip table (🟢/🔴/🟡/⚪) with a plain-language reason for each result once the run completes. The table also includes a "Ran at" column and a chronological step-by-step timeline (reconstructed from each layer's own output-file mtime), so you can see when each layer finished even after reloading the page — the live console log itself is not persisted.
- Individual layers can be toggled on/off before running (`run-self-assessment.sh --layers 1,2,8,15`, or via checkboxes in the Web Dashboard panel) to validate only specific scanners instead of the full ~5 minute run; unselected layers are reported as `"skipped"` rather than pass/fail.
- **Note the inverted polarity for real scans**: self-assessment PASSes a layer when it *does* detect a planted finding (proving the scanner works). A real scan of your own target is the opposite — see the PASS/FAIL gate below.

**✅ Overall Scan PASS/FAIL Gate:**
- Every scan gets a dashboard-only 🟢 PASS / 🔴 FAIL verdict that mirrors `scripts/shell/check-severity-gate.sh`'s default CI policy (`FAIL_ON_CRITICAL=true`, `FAIL_ON_HIGH=true`, `CRITICAL_THRESHOLD=11`, `HIGH_THRESHOLD=51`): up to 10 Critical vulnerabilities and up to 50 High findings pass, counted separately (limits approved by Ronnie Nelson, IRIS-3376). FAIL if there are 11 or more Critical vulnerabilities, any malware hit or secret/compromised-source finding (TruffleHog, Layer 7), or 51 or more High findings; PASS otherwise.
- Shown on the Overview app cards, each application's scan timeline, and the Scan Details page header.
- Does not affect GitHub Actions workflow exit codes or CI job status — this is a dashboard/API-only verdict (`gate_status` field on `GET /api/scans/{scan_id}` and `/api/applications`), computed from the scan's findings independently of the actual `check-severity-gate.sh` run for that scan.
- Reusable workflow callers can override the CI thresholds with `critical_threshold` and `high_threshold`; the dashboard verdict still uses the scanner defaults. See [Build Gates](.github/README.md#build-gates-severity-thresholds).


## 📁 Directory Structure

```
epyon/
├── .github/workflows/          # GitHub Actions workflows
│   ├── epyon-scan.yml          # Reusable security scan workflow
│   ├── target-scan.yml         # Target repository scanning
│   └── scan-private-repo.yml   # Reusable workflow for any repository
├── scripts/shell/              # Shell scripts (Bash-compatible)
│   ├── run-target-security-scan.sh      # Main orchestrator
│   ├── run-baseline-scan.sh             # Baseline scanning with DHI
│   ├── run-api-discovery.sh             # API endpoint detection
│   ├── generate-security-dashboard.sh   # Interactive HTML dashboard
│   ├── generate-interactive-dashboard.sh # Enhanced dashboard with filtering
│   ├── generate-remediation-suggestions.sh # Automated fix recommendations
│   ├── consolidate-security-reports.sh  # Unified reporting
│   ├── run-sonar-analysis.sh
│   ├── run-trufflehog-scan.sh
│   ├── run-clamav-scan.sh
│   ├── run-helm-build.sh
│   ├── run-checkov-scan.sh
│   ├── run-garak-scan.sh
│   ├── run-trivy-scan.sh
│   ├── run-grype-scan.sh
│   ├── run-xeol-scan.sh
│   ├── run-sbom-scan.sh
│   ├── export-api-discovery.sh
│   ├── export-sbom.sh
│   ├── check-severity-gate.sh
│   ├── update-base-images.sh
│   └── ... (48 scripts total)
├── tests/shell/                # Test suite (BATS)
│   ├── test-run-*.bats         # Scanner tests (11 files)
│   ├── test-generate-*.bats    # Dashboard/report tests (4 files)
│   ├── test-export-*.bats      # Export tests (2 files)
│   ├── test-check-*.bats       # Validation tests (2 files)
│   ├── test-consolidate-*.bats # Consolidation tests
│   └── run-tests.sh            # Test runner
├── configuration/
│   └── approved-base-images.conf # DHI baseline images
├── docs/                       # Documentation (index: docs/README.md)
│   ├── architecture/           # System and scan-directory architecture, parsers, diagrams
│   ├── scanning/               # Scan matrix, ignore rules, Anchore/Grype, CVE enrichment
│   ├── compliance/             # STIG, Score Card, security review and test coverage
│   ├── ml-security/            # ML/AI security layers
│   ├── integrations/           # Webhooks, private-repo workflow template
│   ├── releases/               # Release checklist
│   ├── plans/                  # Roadmap and unimplemented plans
│   ├── SECURITY.md             # Vulnerability reporting policy
│   └── README.md               # Documentation index
├── scans/                      # Scan results (isolated directories)
│   └── {project}_{user}_{timestamp}/
│       ├── trivy/
│       ├── grype/
│       ├── checkov/
│       ├── trufflehog/
│       ├── clamav/
│       ├── xeol/
│       ├── garak/
│       ├── sbom/
│       ├── api-discovery/
│       └── consolidated-reports/
│           └── dashboards/
│               └── security-dashboard.html
└── baseline/                   # Baseline scan repository
    └── comet-starter/          # MetroStar baseline project
```
│           ├── html-reports/     # Tool-specific HTML reports
│           ├── markdown-reports/ # Summary reports
│           └── csv-reports/      # Data exports
└── docs/                      # Guides and references (see docs/README.md)
```

## 🗄️ Scan Storage & Retention

`scans/` can grow unbounded over time (raw tool output for every scan, every run). Epyon's web backend now bounds this with a durable SQLite database plus an automatic retention sweep:

- **Database**: `web/data/epyon.db` stores each scan's parsed summary (findings, STIG results, score card) — the same data the dashboard renders. Raw scan scripts are unchanged; they still write to `scans/{app}_{timestamp}/` as before.
- **Retention window**: folders older than `EPYON_SCAN_RETENTION_DAYS` (default **90**) are compressed (tar+gzip, typically ~10x smaller) into the database and removed from disk. Their summary/history remains available indefinitely — dashboards, trend charts, and `GET /api/scans/{id}` keep working.
- **Restoring raw files**: endpoints that need raw files (SBOM downloads, ZIP export, STIG markdown/CKLB) return `410 Gone` with a hint once a scan is archived. Call `POST /api/scans/{id}/restore` to re-extract its files to disk for `EPYON_SCAN_RESTORE_HOURS` (default **24**).
- **Automatic sweep**: the backend runs the ingest+archive sweep once at startup and then daily. Manually trigger it with `POST /api/retention/run`, or check status with `GET /api/retention/status`.
- **CLI tool**: `scripts/shell/scan-db-tool.py` supports one-time backfill of existing scans and cron/manual operation:

```bash
# One-time: ingest every existing scans/ folder into the DB (idempotent, safe to re-run)
python3 scripts/shell/scan-db-tool.py backfill

# Ingest new scans and archive+prune anything already older than 90 days
python3 scripts/shell/scan-db-tool.py backfill --apply-retention

# Manual/cron-driven sweep (same logic the backend runs daily)
python3 scripts/shell/scan-db-tool.py sweep [--retention-days 90] [--dry-run]

# Check retention status/history
python3 scripts/shell/scan-db-tool.py status

# Temporarily restore an archived scan's raw files
python3 scripts/shell/scan-db-tool.py restore --scan-id <scan_id> [--hours 24]
```

> **Disk space note**: run `backfill --apply-retention` (or `sweep`) when you have adequate free disk space — it briefly holds each folder in memory while compressing, and writes to `web/data/epyon.db`. On a nearly-full disk, prefer running it once during a maintenance window rather than as a background task.

## 🚀 Quick Start

### 1. Verify Container Runtime

Before running scans, verify your container runtime is properly configured:

```bash
# Check Docker/Podman/nerdctl detection and permissions
./scripts/shell/check-docker-runtime.sh

# If you see "Container runtime requires elevated permissions"
# Follow the instructions to activate your docker group membership
# (typically requires logging out and back in)

# Temporary workaround: run with sudo
sudo ./scripts/shell/check-docker-runtime.sh
```

**Supported Container Runtimes:**
- Docker (Docker Engine, Docker Desktop)
- Podman (rootless or rootful)
- nerdctl (containerd CLI)
- Alternative Docker distributions (Colima, Rancher Desktop, OrbStack)

All scripts automatically detect and use whichever runtime is available.

### 2. Target-Aware Security Scanning (Recommended)

Scan any external application or directory with comprehensive security analysis and centralized output:

```bash
# Quickest start — use the root entry point (no need to remember script paths)
./epyon.sh /path/to/your/project           # Full scan (all 26 layers)
./epyon.sh /path/to/your/project quick     # Quick scan
./epyon.sh --help                          # Full option reference

# Or call the scanner directly
# Quick scan (core tools: Syft, TruffleHog, ClamAV, Trivy, Grype)
./scripts/shell/run-target-security-scan.sh "/path/to/your/project" quick

# Full scan (all layers)
./scripts/shell/run-target-security-scan.sh "/path/to/your/project" full

# Scan a Git repository directly
./scripts/shell/run-target-security-scan.sh "https://github.com/user/repo.git" full

# Image-focused security scan (6 container tools)
./scripts/shell/run-target-security-scan.sh "/path/to/your/project" images

# Scan a container image directly — no source checkout required
./scripts/shell/run-target-security-scan.sh --scan-image nginx:1.27-alpine        # Local image already loaded
./scripts/shell/run-target-security-scan.sh --scan-image ghcr.io/org/app:latest   # Pull from a registry
./scripts/shell/run-target-security-scan.sh --scan-image ./my-image.tar          # Local docker-save tarball
./scripts/shell/run-target-security-scan.sh --scan-image https://example.com/images/app.tar.gz  # Download & load

# Analysis-only mode (existing reports)
./scripts/shell/run-target-security-scan.sh "/path/to/your/project" analysis

# Windows with WSL (Windows Subsystem for Linux)
# Ensure you're in the epyon repository directory
cd C:\path\to\epyon

# Quick scan - local directory
wsl ./scripts/shell/run-target-security-scan.sh "/mnt/c/path/to/your/project" quick

# Full scan - local directory (convert Windows paths to WSL format)
wsl ./scripts/shell/run-target-security-scan.sh "/mnt/c/Users/username/Desktop/project" full

# Full scan - Git repository
./scripts/shell/run-target-security-scan.sh "https://github.com/user/repo.git" full

# Image-focused security scan
./scripts/shell/run-target-security-scan.sh "/path/to/project" images

# Scan specific subdirectory within a Git repository (sparse-checkout)
./scripts/shell/run-target-security-scan.sh --subdir apps/api "https://github.com/user/repo.git" full
./scripts/shell/run-target-security-scan.sh --subdir apps/sapphire-splunk/sapphire-ai-api "https://github.com/MetroStar/sapphire.git"
```

**Windows Users - Path Conversion:**
When using WSL, Windows paths must be converted to WSL format:
- Windows: `C:\Users\username\project` → WSL: `/mnt/c/Users/username/project`
- Windows: `D:\repos\myapp` → WSL: `/mnt/d/repos/myapp`

**Windows Users - WSL Prerequisites:**
```bash
# 1. Enable WSL (if not already enabled)
wsl --install

# 2. Ensure Docker Desktop is running with WSL 2 backend
# Open Docker Desktop → Settings → Resources → WSL Integration
# Enable integration with your WSL distribution

# 3. Verify Docker is accessible from WSL
wsl docker --version
wsl docker ps

# 4. Fix line endings for shell scripts (one-time setup)
wsl bash -c "find ./scripts/shell -name '*.sh' -type f -exec sed -i 's/\r$//' {} \;"
wsl bash -c "chmod +x ./scripts/shell/*.sh"
```

**Isolated Scan Architecture:**
All scan results are stored in `scans/{scan_id}/` where `scan_id` format is:
```
{target_name}_{username}_{timestamp}
Example: comet_rnelson_2025-11-25_09-40-22
```

**Complete Scan Isolation:**
- Each scan is self-contained in its own directory
- No centralized reports/ directory - full isolation for audit trails
- Tool-specific subdirectories: `trufflehog/`, `clamav/`, `sonar/`, etc.
- Consolidated reports: `consolidated-reports/dashboards/security-dashboard.html`
- Historical scans preserved indefinitely for compliance and trending

**Quick Dashboard Access:**
```bash
# Simplest way - opens latest scan dashboard automatically
./scripts/shell/open-latest-dashboard.sh

# Or manually open latest
LATEST_SCAN=$(ls -t scans/ | head -1)
open scans/$LATEST_SCAN/consolidated-reports/dashboards/security-dashboard.html

# Regenerate dashboard for latest scan (if needed)
./scripts/shell/consolidate-security-reports.sh  # Auto-detects latest scan
```

### Cross-Platform Script Execution

**Unix/Linux/macOS (Shell):**
```bash
cd /path/to/epyon

# Full scan - all 26 layers (recommended)
./epyon.sh "/path/to/project" full

# Individual Layer Execution using TARGET_DIR method:

# Layer 1: SBOM Generation (Syft - CycloneDX + Syft JSON)
TARGET_DIR="/path/to/project" ./scripts/shell/run-sbom-scan.sh

# Layer 8: Secret Detection (TruffleHog)
TARGET_DIR="/path/to/project" ./scripts/shell/run-trufflehog-scan.sh filesystem

# Layer 10: Code Quality Analysis (SonarQube)
TARGET_DIR="/path/to/project" ./scripts/shell/run-sonar-analysis.sh

# Layer 11: Malware Detection (ClamAV)
TARGET_DIR="/path/to/project" ./scripts/shell/run-clamav-scan.sh

# Layer 14: Helm Chart Building - Interactive ECR authentication
TARGET_DIR="/path/to/project" ./scripts/shell/run-helm-build.sh

# Layer 13: IaC Security (Checkov)
TARGET_DIR="/path/to/project" ./scripts/shell/run-checkov-scan.sh filesystem

# Layer 15: Container Security (Trivy)
TARGET_DIR="/path/to/project" ./scripts/shell/run-trivy-scan.sh filesystem

# Layer 2: Vulnerability Scanning (Grype)
TARGET_DIR="/path/to/project" ./scripts/shell/run-grype-scan.sh filesystem

# Layer 6: EOL Detection (Xeol)
TARGET_DIR="/path/to/project" ./scripts/shell/run-xeol-scan.sh filesystem

# Layer 16: Container Analysis (Anchore)
TARGET_DIR="/path/to/project" ./scripts/shell/run-anchore-scan.sh

# Layer 25: LLM Security Probing (Garak — opt-in via RUN_GARAK=true)
TARGET_DIR="/path/to/project" ./scripts/shell/run-garak-scan.sh

# Layer 20: Pickle/Serialization Safety
TARGET_DIR="/path/to/model-repo" ./scripts/shell/run-picklescan.sh

# Layer 21: Model Card Compliance
TARGET_DIR="/path/to/model-repo" ./scripts/shell/run-modelcard-check.sh

# Report Consolidation (integrated into complete scan)
./scripts/shell/consolidate-security-reports.sh
```

> **Windows Users**: Use WSL (Windows Subsystem for Linux) with the bash commands above. See the WSL prerequisites section for setup instructions. Native PowerShell is not supported — all Epyon scripts are Bash-based.

### Baseline Scanning for Scanner Drift Detection

Epyon currently supports local baseline scanning for scanner drift validation.

GitHub Actions scan modes are `quick`, `full`, and `stig`.

#### Local Baseline Scanning (Recommended for Scanner Validation)

**For validating scanner consistency and detecting tool drift:**

```bash
# Run initial baseline scan (clones comet-starter if needed)
./scripts/shell/run-baseline-scan.sh

# Update repository and run new baseline scan
./scripts/shell/run-baseline-scan.sh --update-repo

# Mark the most recent scan as official baseline (with SHA256 hash)
./scripts/shell/run-baseline-scan.sh --set-baseline

# Mark a specific scan as official baseline
./scripts/shell/run-baseline-scan.sh --set-baseline comet-starter_rnelson_2026-01-22_08-41-30

# Compare latest scan with official baseline
./scripts/shell/run-baseline-scan.sh --compare

# List all baseline scans (★ marks official baseline)
./scripts/shell/run-baseline-scan.sh --list
```

**Local Baseline Features:**
- 🎯 **Consistent Reference**: Uses MetroStar/comet-starter as standard baseline application
- 🔐 **SHA256 Hashing**: Cryptographic hash of security findings for integrity verification
- 📌 **Official Baseline**: Mark and track a specific scan as the authoritative reference
- 📊 **Drift Detection**: Compare scans over time to detect tool inconsistencies
- ✅ **0% Error Margin**: Validate identical results when scanning the same codebase
- 📈 **Historical Tracking**: All baseline scans preserved with timestamps and commit info
- 🔍 **Visual Comparison**: Automatically opens dashboards side-by-side for analysis
- 🔒 **Integrity Verification**: Baseline reference file with hash prevents tampering

**Baseline Reference File** (`baseline/.baseline-reference`):
```bash
BASELINE_SCAN_ID="comet-starter_rnelson_2026-01-22_08-41-30"
BASELINE_SCAN_PATH="scans/comet-starter_rnelson_2026-01-22_08-41-30"
BASELINE_HASH="c5096e8ed66e4b612c4b5629ac9e6fec1a1db679f184d2d515a0240189b34629"
BASELINE_HASH_ALGORITHM="SHA256"
BASELINE_REPO_COMMIT="a46f32b"
BASELINE_SET_DATE="2026-01-22T14:47:55Z"
BASELINE_SET_BY="rnelson"
```

**Use Cases:**
- **GitHub Actions**: Compare security posture between releases, track vulnerability trends, establish benchmarks
- **Local Scanning**: Validate scanner updates, ensure tool signatures are current, detect configuration drift
- **Both**: Compliance audit trails, verify consistent results, support Waypoint 1 ("0% margin of error")

**Workflow Example:**
```bash
# 1. Run initial baseline and set it as official
./scripts/shell/run-baseline-scan.sh
./scripts/shell/run-baseline-scan.sh --set-baseline

# 2. After tool updates, run new scan and compare
./scripts/shell/run-baseline-scan.sh --update-repo
./scripts/shell/run-baseline-scan.sh --compare

# 3. If results are identical, no drift detected ✅
# 4. If results differ, investigate scanner drift ⚠️
```

### Security Dashboard Access

```bash
# Open latest scan's interactive dashboard
LATEST_SCAN=$(ls -t scans/ | head -1)
open scans/$LATEST_SCAN/consolidated-reports/dashboards/security-dashboard.html

# Or specify a particular scan
open scans/comet_rnelson_2025-11-25_09-40-22/consolidated-reports/dashboards/security-dashboard.html

# Open latest baseline scan dashboard
LATEST_BASELINE=$(ls -t scans/comet-starter_* | head -1)
open $LATEST_BASELINE/consolidated-reports/dashboards/security-dashboard.html

# Validate required review artifacts after a scan
bash scripts/shell/validate-scan-output.sh "scans/$LATEST_SCAN"

# Open official baseline dashboard (if set)
if [ -f baseline/.baseline-reference ]; then
    source baseline/.baseline-reference
    open "${BASELINE_DASHBOARD}"
fi
```

## 📊 Enterprise Features

### 🎯 Target-Aware Architecture
- **External Directory Support**: Scan any project without file copying
- **Path Intelligence**: Automatic detection of project structure and technologies
- **Flexible Target Modes**: Support for monorepos, microservices, and legacy applications
- **Non-Destructive Scanning**: Read-only analysis with no project modifications

### 🔐 Enterprise Authentication
- **AWS ECR Integration**: Automatic ECR authentication with graceful fallbacks
- **SonarQube Enterprise**: Multi-location config discovery and interactive credentials
- **Container Registry Support**: Private registry authentication for image scanning
- **Service Account Compatibility**: JWT and token-based authentication support

### 📊 Advanced Coverage Analysis
- **LCOV Format Integration**: SonarQube-standard coverage format for professional reporting
- **Multi-Format Support**: Automatic fallback from LCOV to JSON coverage formats
- **Coverage Calculation**: 92.51% LCOV (professional) vs 95.33% JSON (simplified) methodologies
- **Target-Aware Scanning**: `TARGET_DIR` environment variable method for clean path handling

### 🛡️ Comprehensive Security Coverage
- **15-Layer Security Model**: Complete DevSecOps pipeline coverage
- **Real-Time Scanning**: Live vulnerability databases with automatic updates
- **Multi-Format Analysis**: Source code, containers, infrastructure, dependencies
- **Compliance Support**: NIST, OWASP, CIS benchmarks integration

### 🔔 Real-Time Webhook Notifications
- **Progress Tracking**: Real-time scan progress updates without polling
- **Zero Workflow Changes**: Works with any workflow that runs Epyon
- **Secure HMAC Signatures**: Cryptographic validation of webhook payloads
- **Graceful Degradation**: Automatic retry with soft failures — never blocks scans
- **Management UI Integration**: Native support for Barbatos and other orchestration tools

Configure webhooks via environment variables — no workflow modifications required:
```bash
export EPYON_CALLBACK_URL="https://your-server.com/webhook/epyon"
export EPYON_JOB_ID="scan-12345"
export EPYON_WEBHOOK_SECRET="your-shared-secret"
```

See [Webhook Integration Guide](docs/integrations/WEBHOOK_INTEGRATION_GUIDE.md) for full details.

### � Intelligent Severity Gates
- **Container Exclusion**: Container image vulnerabilities marked informational only (not included in build failures)
- **Filesystem Focus**: Build failures based on application code and filesystem vulnerabilities
- **Configurable Thresholds**: Default fails on Critical and High severity findings
- **Warning-Only Mode**: Optional mode to report vulnerabilities without failing builds
- **Granular Control**: Separate controls for critical vs high severity findings

**What's Excluded from Build Failures:**
- ❌ Container base image vulnerabilities (Grype image scans, Trivy base scans)
- ℹ️ These are still scanned and reported as "informational only"

**What Causes Build Failures:**
- ✅ Application code vulnerabilities (Grype SBOM scans)
- ✅ Filesystem vulnerabilities (Trivy filesystem scans)
- ✅ Exposed secrets (TruffleHog)
- ✅ IaC misconfigurations (Checkov)

**Rationale:** Container base image vulnerabilities are often outside developer control and require coordinated updates. By excluding them from build failures, teams can focus on vulnerabilities they can immediately remediate while still tracking container security separately.

### �📊 Advanced Reporting & Analytics
- **Interactive Dashboards**: Rich HTML reports with filtering and search
- **Trend Analysis**: Security posture tracking over time
- **Executive Summaries**: C-level reporting with risk prioritization
- **Integration APIs**: JSON output for CI/CD pipeline integration

### ⚡ Performance & Reliability
- **Graceful Failure Handling**: Continues scanning on individual tool failures
- **Resource Optimization**: Efficient scanning with configurable parallelization
- **Large Codebase Support**: Tested on 448MB+ projects with 63K+ files
- **Platform Support**: Unix/Linux/macOS with shell scripts

## 🔧 Tools and Technologies

- **Docker**: Containerized execution environment
- **SonarQube**: Code quality and test coverage analysis with LCOV format support
- **TruffleHog**: Secret and credential detection
- **ClamAV**: Antivirus and malware scanning
- **Helm**: Kubernetes chart building and validation
- **Checkov**: Infrastructure-as-Code security scanning
- **Trivy**: Container and Kubernetes vulnerability scanning
- **Grype**: Advanced vulnerability scanning with SBOM generation
- **Xeol**: End-of-Life software detection
- **Syft**: Software Bill of Materials (SBOM) generation
- **Anchore**: Container and software composition analysis

---

## 🐍 Python & AI Application Security

### Current Capabilities

Epyon provides **excellent security coverage for Python applications** with comprehensive scanning across traditional security domains:

#### ⭐⭐⭐⭐⭐ Python Security Coverage (5/5)

| Security Domain | Tools | Coverage |
|----------------|-------|----------|
| **Dependency Vulnerabilities** | Grype, Trivy | ✅ Excellent - Scans Python packages, requirements.txt, Pipfile, poetry.lock |
| **Code Quality** | SonarQube | ✅ Excellent - Python-specific rules, complexity analysis, code smells |
| **Secret Detection** | TruffleHog | ✅ Excellent - API keys, tokens, credentials in Python code |
| **End-of-Life Libraries** | Xeol | ✅ Excellent - Identifies deprecated Python packages |
| **Infrastructure Security** | Checkov | ✅ Excellent - Terraform, Kubernetes, Docker for Python deployments |
| **Container Security** | Trivy, Grype | ✅ Excellent - Python container images and base layers |

**What Works Great:**
- 🐍 **Python Package Scanning**: Automatic detection of `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `setup.py`
- 🔒 **CVE Detection**: Real-time vulnerability databases for PyPI packages
- 📊 **Code Quality**: SonarQube's Python analyzer with comprehensive rule sets
- 🔑 **Secret Scanning**: Detection of hardcoded credentials, API keys, tokens
- 🐳 **Container Images**: Full scanning of Python base images (python:3.x, alpine, etc.)

#### ⭐⭐⭐⭐⭐ AI/ML Security Coverage (5/5)

**Current AI/ML Capabilities:**
- ✅ **Python ML Libraries**: Scans vulnerabilities in TensorFlow, PyTorch, scikit-learn, etc.
- ✅ **Dependency Security**: Detects CVEs in ML framework dependencies + typosquatted ML packages (Layer 3)
- ✅ **Container Security**: Scans ML model serving containers (TensorFlow Serving, TorchServe)
- ✅ **Code Quality**: Analyzes ML training scripts and inference code
- ✅ **LLM Safety (Garak)**: Prompt injection, jailbreaking, and safety probe testing (Layer 25)
- ✅ **Comprehensive Model File Analysis**: Multi-format scanner for pickle, PyTorch JIT, ONNX, TensorFlow exploits (Layer 20)
- ✅ **Model Card Compliance**: Validates HuggingFace model cards against documentation standards (Layer 21)
- ✅ **Model Provenance & Threat Intelligence**: Blocklist matching, typosquatting detection, signature verification (Layer 22)
- ✅ **Inference Environment Security**: Dockerfile/K8s manifest security analysis for 25+ misconfigurations (Layer 23)
- ✅ **ML Runtime Behavioral Analysis**: Opt-in sandboxed model loading with behavior monitoring (Layer 24)
- ✅ **ML STIG Compliance**: 15 AI/ML security controls assessed via rule-based analysis; opt-in with `EPYON_STIG_ML_CONTROLS=true`, not part of the default STIG scan

### Recommended Usage for Python/AI Projects

#### Standard Python Application
```bash
# Comprehensive Python security scan
./scripts/shell/run-target-security-scan.sh "/path/to/python-app" full

# Quick Python vulnerability check
./scripts/shell/run-target-security-scan.sh "/path/to/python-app" quick
```

#### Python ML/AI Application
```bash
# Full ML security scan — all 26 layers including ML provenance + infrastructure
RUN_MODEL_PROVENANCE=true RUN_INFERENCE_SECURITY=true \
  ./scripts/shell/run-target-security-scan.sh "/path/to/ml-app" full

# Quick ML security check — Layers 1, 2, 3, 8, 15, 20, 22 only
RUN_PICKLESCAN=true RUN_MODEL_PROVENANCE=true \
  ./scripts/shell/run-target-security-scan.sh "/path/to/ml-app" quick

# Comprehensive audit with runtime analysis (slow, opt-in only)
OPENAI_API_KEY=sk-xxx RUN_ML_RUNTIME=true RUN_STIG=true \
  ./scripts/shell/run-target-security-scan.sh "/path/to/ml-app" full

# Runtime analysis sandboxed against a remote Docker engine (e.g. reachable
# only over VPN, for hosts without local container support)
RUN_ML_RUNTIME=true ML_RUNTIME_DOCKER_HOST=tcp://172.16.20.103:11345 \
  ./scripts/shell/run-target-security-scan.sh "/path/to/ml-app" full

# HuggingFace model repository scan
./scripts/shell/run-target-security-scan.sh "/path/to/hf-model" huggingface

# Container-focused ML deployment scan
./scripts/shell/run-target-security-scan.sh "/path/to/ml-deployment" images
```

### Example Scan Output (Python Application)

```bash
✅ TruffleHog: 0 secrets detected (scanned Python source files)
✅ Grype: 12 vulnerabilities in Python packages (3 High, 9 Medium)
   - Django 3.2.0 → CVE-2023-12345 (High) - Upgrade to 3.2.5
   - requests 2.25.0 → CVE-2023-67890 (Medium) - Upgrade to 2.28.1
✅ SonarQube: 85.2% code coverage, 15 code smells (Python-specific rules)
✅ Trivy: Python:3.9-slim base image - 4 OS vulnerabilities
✅ Xeol: 2 EOL packages detected (Flask 1.1.x, Jinja2 2.x)
```

### Best Practices for Python/AI Security

1. **Regular Scanning**: Run `full` scans weekly for Python applications
2. **Container Hygiene**: Use minimal base images (python:3.x-slim, alpine)
3. **Dependency Pinning**: Lock versions in `requirements.txt` or `poetry.lock`
4. **Secret Management**: Never commit API keys - use environment variables
5. **ML Model Security**: Store trained models separately from code repositories
6. **LLM API Security**: Rotate API keys regularly, use scoped permissions
7. **Code Review**: Use SonarQube quality gates for Python code
8. **SBOM Compliance**: Export SBOM in standard formats for supply chain security

### 📦 SBOM Pipeline & Supply Chain Security

Epyon generates a CycloneDX SBOM at scan time and automatically enriches it with four layers of supply chain analysis.

#### SBOM Output

Each scan writes `scans/{scan_id}/sbom/sbom-{scan_id}.cyclonedx.json` — a standards-compliant CycloneDX JSON file compatible with Dependency-Track, Snyk, JFrog Xray, and OWASP OSS Index.

#### Supply Chain Enrichment Layers

| Layer | Script | What it does |
|-------|--------|-------------|
| **License Compliance** | `check-severity-gate.sh` | Fails build on copyleft licenses (GPL, AGPL, SSPL, EUPL, CDDL, MPL, LGPL) detected in CycloneDX SBOM |
| **Dependency Lineage** | `generate-sbom-lineage.sh` | Builds parent→child dependency tree via `pipdeptree` (Python) and `npm ls` (Node.js); enriches CycloneDX `dependencies[]` |
| **Hash Verification** | `verify-sbom-hashes.sh` | Cross-references SHA-256 of all `pkg:pypi` components against PyPI published digests; flags tampered packages |
| **VEX Suppressions** | `run-vex.sh` | Manage OpenVEX 0.2.0 justification documents; apply to Grype results to suppress accepted false positives |

#### VEX Workflow

```bash
# Create a justified suppression for a CVE
./scripts/shell/run-vex.sh create CVE-2024-1234 requests 2.31.0 vulnerable_code_not_in_execute_path

# List all VEX statements for a target
./scripts/shell/run-vex.sh list

# Apply VEX suppressions to Grype results
./scripts/shell/run-vex.sh apply
```

VEX documents are stored in `{target_dir}/.epyon/vex/` and applied automatically during `consolidate-security-reports.sh`.

#### Dashboard Integration

All enrichment data surfaces inline in the SBOM accordion on the security dashboard — no separate tabs needed. Each package row shows:
- License badge (green = allowed, red = copyleft denied, yellow = unknown)
- Dependency counts (↓ deps pulled in, ↑ packages that use it)
- Hash verification status (PyPI packages only)
- VEX suppression indicator (if any CVEs have been justified)

#### Integration Examples

**Dependency-Track (Vulnerability Analysis):**
```bash
curl -X POST https://dependency-track.example.com/api/v1/bom \
  -H "X-Api-Key: YOUR_API_KEY" \
  -F "project=PROJECT_UUID" \
  -F "bom=@scans/{scan_id}/sbom/sbom-{scan_id}.cyclonedx.json"
```

**Snyk Vulnerability Scanning:**
```bash
snyk test --file=scans/midas_user_2026-01-22/sbom/exports/sbom.cyclonedx.json
```

**JFrog Xray:**
```bash
# Import via Xray UI: Settings → SBOM → Upload
# Select: CycloneDX JSON or SPDX JSON
```

#### SBOM Features

- **✅ Comprehensive Package Detection**: All Python packages from requirements.txt, requirements.lock, poetry.lock, Pipfile.lock
- **✅ Multi-Ecosystem Support**: Python, Node.js, Go, Java, Ruby, Rust, OS packages
- **✅ Version Pinning**: Exact package versions for reproducible builds
- **✅ License Information**: Software license metadata included
- **✅ Dependency Relationships**: Package dependency tree mapping
- **✅ PURL Identifiers**: Package URL (PURL) for universal identification
- **✅ Compliance Ready**: NTIA Minimum Elements compliant

### 🌐 API Discovery Export & Integration

Epyon discovers and catalogs APIs in your applications, preparing comprehensive inventories for security scanning and integration.

#### Discovered API Types

| Discovery Method | Sources | Frameworks Supported |
|-----------------|---------|---------------------|
| **OpenAPI/Swagger Specs** | `openapi.json`, `swagger.yaml` | All OpenAPI 2.0/3.0 compliant |
| **Python Routes** | Flask, Django, FastAPI decorators | Flask, Django REST, FastAPI |
| **Node.js Routes** | Express, Next.js, Fastify routes | Express, Next.js, Fastify, Nest.js |
| **Java Routes** | Spring annotations | Spring Boot, JAX-RS |
| **GraphQL Schemas** | `schema.graphql`, `.gql` files | Apollo, GraphQL Yoga |

#### Export Commands

```bash
# Export latest scan API discovery
./scripts/shell/export-api-discovery.sh

# Export specific scan
./scripts/shell/export-api-discovery.sh midas_rnelson_2026-01-22_10-28-22

# Export and copy to Desktop for easy access
./scripts/shell/export-api-discovery.sh --desktop

# Export to custom directory
./scripts/shell/export-api-discovery.sh -o /tmp/api-exports

# View export options
./scripts/shell/export-api-discovery.sh --help
```

#### Export Location

API discovery exports are saved to:
- **Scan Directory**: `scans/{scan_id}/api/exports/api-discovery-{scan_id}.json`
- **Desktop Copy** (with `--desktop` flag): `~/Desktop/api-discovery/`

#### Integration Examples

**Postman Collection Import:**
```bash
# Open Postman → Import → Select api-discovery-{scan_id}.json
# Postman auto-detects endpoints and creates collection
```

**Swagger UI:**
```bash
# Extract OpenAPI specs from discovery
jq '.discovery_methods.openapi_specs[]' scans/midas_user_2026-01-22/api/exports/api-discovery-*.json

# Serve with Swagger UI
docker run -p 80:8080 -e SWAGGER_JSON=/api/openapi.json \
  -v $(pwd)/scans/midas_user_2026-01-22/api:/api \
  swaggerapi/swagger-ui
```

**API Security Testing:**
```bash
# Extract all endpoints for security scanning
jq -r '.discovery_methods.code_routes[][] | "\(.method) \(.endpoint)"' \
  scans/midas_user_2026-01-22/api/exports/api-discovery-*.json

# Feed to OWASP ZAP or Burp Suite for API testing
```

**Custom Integration:**
```bash
# Parse with jq for automation
jq '.summary' api-discovery-*.json
jq '.discovery_methods.code_routes.python[]' api-discovery-*.json
jq '.summary.frameworks_detected' api-discovery-*.json
```

#### API Discovery Features

- **✅ Code-Level Detection**: Analyzes source code for API route definitions
- **✅ Multi-Framework Support**: Python, Node.js, Java web frameworks
- **✅ OpenAPI Spec Discovery**: Finds and catalogs API specifications
- **✅ GraphQL Schema Detection**: Identifies GraphQL endpoints and schemas
- **✅ Method & Path Extraction**: HTTP methods (GET, POST, etc.) and URL paths
- **✅ Authentication Detection**: Identifies protected routes and auth requirements
- **✅ Framework Detection**: Automatically identifies API frameworks in use
- **✅ Export Ready**: JSON format for integration with security tools

#### Dashboard Integration

The security dashboard displays discovered APIs with:
- Total endpoints found badge
- Framework detection summary
- Route breakdown by language
- OpenAPI specification links
- One-click export functionality

### Limitations & Workarounds

**Current Limitation**: No adversarial robustness testing  
**Workaround**: Integrate IBM ART in ML training pipelines

---

## 📊 Coverage Analysis Methodology

### LCOV Format Integration (November 6, 2025)
Our SonarQube integration now uses **LCOV format** as the primary coverage source, aligning with SonarQube's standard methodology:

```bash
# Coverage Results Comparison:
# • LCOV Format:    92.51% (SonarQube-standard, professional metric)
# • JSON Fallback:  95.33% (simplified line counting)  
# • SonarQube Server: 74.4% (comprehensive with branch coverage)
```

**Key Improvements:**
- ✅ **LCOV Priority**: Uses `lcov.info` first, falls back to JSON coverage files
- ✅ **SonarQube Alignment**: Same format that SonarQube analyzes natively  
- ✅ **Professional Reporting**: More accurate coverage calculation methodology
- ✅ **TARGET_DIR Support**: Clean path handling for external project scanning

## 🏷️ Releases & Versioning

Epyon is released as **annotated git tags on `main`** (`vX.Y.Z`). Each tag publishes a [GitHub Release](https://github.com/MetroStar/epyon/releases) with a source archive (`epyon-X.Y.Z.tar.gz`), a CycloneDX SBOM (`epyon-X.Y.Z.cdx.json`), a `.sha256` file for each, and release notes assembled from merged pull requests. The first tagged release is `v3.47.0`.

**For consumers:** pin the reusable workflow to a tag, or to a commit SHA for the strongest guarantee, instead of `@main`:

```yaml
uses: MetroStar/epyon/.github/workflows/epyon-scan.yml@vX.Y.Z
```

The Epyon version a scan reports comes from the `VERSION` file at that ref, which equals the tag. Verify a download with `gh release download vX.Y.Z --pattern 'epyon-X.Y.Z.tar.gz*'`, then `shasum -a 256 --check epyon-X.Y.Z.tar.gz.sha256`.

**For contributors:**
- Every pull request needs a `## Release notes` block (the PR template has one) with bullets under `### Added`, `### Changed`, `### Fixed`, `### Removed`, `### Security` or `### Deprecated`, or the `no-release-notes` label. The `Release notes` check reports a missing block; it is advisory for now.
- Every shipping change still updates `VERSION`, `CHANGELOG.md` and `README.md`.

**For maintainers:** pick `X.Y.Z` from the merged PRs (PATCH for fixes and docs, MINOR for features, MAJOR for breaking changes to the CLI, scan output schema or workflow contract), then:

```bash
git fetch origin
git tag -a vX.Y.Z -m vX.Y.Z origin/main
git push origin vX.Y.Z
```

The tag must equal `VERSION`, or the release fails. Run `gh workflow run release.yml --ref main -f dry_run=true` to build and verify without publishing. The full checklist, including verification and recovery, is in [docs/releases/RELEASE_CHECKLIST.md](docs/releases/RELEASE_CHECKLIST.md).

## 📖 Documentation

### Complete Documentation Library
- **[docs/README.md](docs/README.md)** - Documentation index and navigation guide
- **[docs/releases/RELEASE_CHECKLIST.md](docs/releases/RELEASE_CHECKLIST.md)** - Tagging, release verification, recovery, PR release notes and pinning a release
- **[docs/architecture/SCAN_DIRECTORY_ARCHITECTURE.md](docs/architecture/SCAN_DIRECTORY_ARCHITECTURE.md)** - Scan output organization and isolation model
- **[docs/scanning/SCAN_MANIFEST_GUIDE.md](docs/scanning/SCAN_MANIFEST_GUIDE.md)** - Cryptographic manifest creation and verification
- **[docs/scanning/IGNORE_RULES_GUIDE.md](docs/scanning/IGNORE_RULES_GUIDE.md)** - `.epyon-ignore.yml` suppression configuration guide, including package-version rules for identified vulnerabilities
- **[docs/scanning/ANCHORE_CONFIGURATION_GUIDE.md](docs/scanning/ANCHORE_CONFIGURATION_GUIDE.md)** - Anchore false-positive prevention and scanner configuration
- **[docs/architecture/DEDUPLICATION_IMPLEMENTATION.md](docs/architecture/DEDUPLICATION_IMPLEMENTATION.md)** - Finding deduplication logic and implementation details
- **[docs/compliance/SECURITY_REVIEW_AND_TEST_COVERAGE.md](docs/compliance/SECURITY_REVIEW_AND_TEST_COVERAGE.md)** - Security review and test coverage analysis
- **[docs/compliance/STIG_SCANNING_TECHNICAL_REFERENCE.md](docs/compliance/STIG_SCANNING_TECHNICAL_REFERENCE.md)** - STIG assessment workflow, freeze logic and engine internals
- **[docs/compliance/SCORE_CARD_GUIDE.md](docs/compliance/SCORE_CARD_GUIDE.md)** - How the Score Card is calculated, where its numbers come from, and how to verify them
- **[docs/plans/AI Integration Strategy for Epyon.md](docs/plans/AI%20Integration%20Strategy%20for%20Epyon.md)** - CIO roadmap for AI/ML integration opportunities

## 🏆 Achievement Summary

✅ **15-Layer Security Architecture** — TruffleHog, ClamAV, Checkov, Grype, Trivy, Xeol, SonarQube, Helm, API Discovery, SBOM, Garak, API Security Testing, STIG Assessment, PickleScan, Model Card Compliance  
✅ **Multi-Target Scanning** — Local directories, Git repositories, HuggingFace models, monorepo subdirectories  
✅ **FastAPI Web UI** — Run scans, browse results, view STIG findings with evidence tracking, manage suppressions, analyze Score Card  
✅ **Security Score Card** — 6-dimensional weighted assessment (Security 30%, Supply Chain 20%, Code Quality 15%, Compliance 15%, Operational 10%, MOSA 10%)  
✅ **STIG Evidence Tracking** — Complete timeline with AI-generated evidence, confidence scoring, and status change validation  
✅ **AI-Powered Analysis** — STIG control assessment with status change validation and scan summaries via OpenAI  
✅ **Production-Ready** — Docker-based, container-runtime-agnostic, cross-platform  
✅ **789 Automated Tests** — BATS test suite covering all 50 test files (48 scripts)

## 🧪 Unit Testing

### Overview
All shell scripts in `scripts/shell/` have comprehensive unit test coverage using [bats-core](https://github.com/bats-core/bats-core).

### Running Tests
```bash
# Install bats-core (if not already installed)
# Ubuntu/Debian:
sudo apt-get install bats

# macOS:
brew install bats-core

# Run all tests
cd tests/shell
./run-tests.sh

# Run specific test file
bats test-run-trivy-scan.bats
```

### Test Coverage
From the repository root, run `bats tests/shell/test-generate-scan-findings-summary.bats tests/shell/test-check-severity-gate.bats` to cover oversized finding arrays and suppression lists. These regression tests load their large payloads from files so the test harness itself does not exceed Linux's per-argument limit.

- **Total Tests**: 789
- **Test Files**: 50
- **Scripts Covered**: 48 (all shell scripts)
- **Success Rate**: 100%

Tests validate:
- Script existence and permissions
- Proper structure and shebang
- Required functions and dependencies
- Docker integration
- Help documentation
- Tool-specific features

### Coverage Philosophy

We use **structural testing** for shell scripts, which is the industry-standard approach:

- ✅ **100% File Coverage** - Every script has a corresponding test file
- ✅ **107 Test Assertions** - Comprehensive validation of script structure and behavior
- ✅ **Docker Integration Verification** - All containerized tool interactions tested
- ✅ **Function Existence Checks** - Critical functions validated in each script

**Why Structural Testing for Bash?**

Line-by-line execution coverage tools (like kcov) are **not used** for shell scripts because:
- **Conflicts with tooling**: Can interfere with SonarQube analysis and other tools
- **Not industry standard**: Shell script testing focuses on structure/integration over execution paths
- **Diminishing returns**: Structural validation provides sufficient confidence for bash automation
- **Maintenance burden**: Execution coverage adds complexity without proportional value

This approach aligns with enterprise DevOps practices where shell scripts are tested for:
- Correct structure and dependencies
- Proper error handling patterns
- Integration with external tools (Docker, AWS, etc.)
- Expected function definitions

For detailed testing documentation, see [tests/shell/README.md](tests/shell/README.md).

## 🔄 Enterprise Maintenance & Operations

### 📊 Regular Security Operations
```bash
# Weekly comprehensive enterprise scan
./scripts/shell/run-target-security-scan.sh "/path/to/enterprise/app" full

# Daily quick security check  
./scripts/shell/run-target-security-scan.sh "/path/to/enterprise/app" quick

# Container security monitoring
./scripts/shell/run-target-security-scan.sh "/path/to/enterprise/app" images
```

### 🔄 Continuous Monitoring Pipeline
- **Vulnerability Management**: Real-time CVE monitoring with Grype and Trivy
- **Secret Detection**: Continuous credential scanning with TruffleHog
- **Code Quality Gates**: SonarQube integration with quality thresholds
- **Infrastructure Security**: Automated IaC security with Checkov
- **Dependency Lifecycle**: Proactive EOL management with Xeol
- **Malware Protection**: Regular antivirus scanning with ClamAV

### 📈 Performance Optimization
```bash
# Large enterprise project optimization
export EXCLUDE_PATTERNS="node_modules/*,*.min.js,vendor/*"
export MAX_PARALLEL_SCANS="4"
export SCAN_TIMEOUT="3600"

# Resource monitoring
docker stats --format "table {{.Container}}\t{{.CPUPerc}}\t{{.MemUsage}}"
```

## 🚀 Production Deployment

### 📦 Infrastructure Requirements
- **Docker Engine**: Version 20.10+ for container execution
- **System Memory**: 8GB+ recommended for large projects  
- **Disk Space**: 10GB+ for reports and container images
- **Network Access**: Internet connectivity for tool updates
- **Authentication**: AWS CLI configured for ECR access

### 🔐 Security Configuration  
- **Container Security**: All tools run in isolated containers
- **Data Privacy**: Read-only scanning with no data transmission
- **Access Control**: Proper file permissions and user management
- **Audit Logging**: Comprehensive security event logging

### 📊 Monitoring & Alerting
```bash
# Performance monitoring
./scripts/monitor-security-performance.sh

# Alert configuration  
export SLACK_WEBHOOK="your_webhook_url"
export CRITICAL_ALERT_THRESHOLD="0"
export HIGH_ALERT_THRESHOLD="5"
```

---

## 📚 Documentation Suite

### 📖 Complete Documentation Library
- **[docs/README.md](docs/README.md)** - Documentation index and navigation guide
- **[docs/architecture/SCAN_DIRECTORY_ARCHITECTURE.md](docs/architecture/SCAN_DIRECTORY_ARCHITECTURE.md)** - Scan output organization and isolation model
- **[docs/scanning/SCAN_MANIFEST_GUIDE.md](docs/scanning/SCAN_MANIFEST_GUIDE.md)** - Cryptographic manifest creation and verification
- **[docs/scanning/IGNORE_RULES_GUIDE.md](docs/scanning/IGNORE_RULES_GUIDE.md)** - `.epyon-ignore.yml` suppression configuration guide
- **[docs/scanning/ANCHORE_CONFIGURATION_GUIDE.md](docs/scanning/ANCHORE_CONFIGURATION_GUIDE.md)** - Anchore false-positive prevention and scanner configuration
- **[docs/architecture/DEDUPLICATION_IMPLEMENTATION.md](docs/architecture/DEDUPLICATION_IMPLEMENTATION.md)** - Finding deduplication logic and implementation
- **[docs/compliance/SECURITY_REVIEW_AND_TEST_COVERAGE.md](docs/compliance/SECURITY_REVIEW_AND_TEST_COVERAGE.md)** - Security review and test coverage analysis
- **[docs/compliance/STIG_SCANNING_TECHNICAL_REFERENCE.md](docs/compliance/STIG_SCANNING_TECHNICAL_REFERENCE.md)** - STIG assessment workflow, freeze logic and engine internals
- **[docs/compliance/SCORE_CARD_GUIDE.md](docs/compliance/SCORE_CARD_GUIDE.md)** - How the Score Card is calculated, where its numbers come from, and how to verify them
- **[docs/plans/AI Integration Strategy for Epyon.md](docs/plans/AI%20Integration%20Strategy%20for%20Epyon.md)** - CIO roadmap for AI/ML integration opportunities

### 🎯 Quick Reference Commands
```bash
# Complete enterprise security scan
./scripts/shell/run-target-security-scan.sh "/path/to/project" full

# Open latest scan dashboard
LATEST_SCAN=$(ls -t scans/ | head -1)
open scans/$LATEST_SCAN/consolidated-reports/dashboards/security-dashboard.html

# Individual layer execution (TARGET_DIR method)
TARGET_DIR="/path/to/project" ./scripts/shell/run-[tool]-scan.sh

# SonarQube with LCOV coverage format
TARGET_DIR="/path/to/project" ./scripts/shell/run-sonar-analysis.sh

# CI/CD integration
export TARGET_DIR="/workspace" && ./scripts/shell/run-target-security-scan.sh "$TARGET_DIR" full
```

---

**Created**: November 3, 2025  
**Updated**: May 27, 2026  
**Version**: 3.4.0  
**Status**: ✅ **ENTERPRISE PRODUCTION READY**

### 🆕 Latest Updates (v3.4.0) - Security Score Card & STIG Evidence Tracking
- ✅ **Security Score Card system**: 6-dimensional weighted scoring framework (Security 30%, Supply Chain 20%, Code Quality 15%, Compliance 15%, Operational 10%, MOSA 10%) mapping 0-100 scores to DoD/NASA TRL 1-9 and letter grades (A+ through F)
- ✅ **Score Card generation engine** (`generate-trl-score.py`): 591-line Python script with evidence-based logic, reading 15+ scan output files; includes 4 weight profiles (DEFAULT, ML, STIG, QUICK); outputs `trl-assessment.json`
- ✅ **Score Card Web UI**: Auto-generates on scan detail page via POST `/api/scans/{scan_id}/scorecard`; collapsible card with overall grade, TRL, weighted score, and 6 clickable dimension cards with progress bars
- ✅ **Dimension detail modals**: Click any dimension card to see large score display, progress bar, weight %, and complete metric breakdown
- ✅ **Score Card CI integration**: Automatically generates in `run-epyon-scan-ci.sh` after dashboard step; 23 BATS tests for full coverage
- ✅ **STIG history evidence tracking**: Matrix cells show evidence tooltips (status, confidence, evidence text truncated to 200 chars); 🔄 change indicators when evidence differs from previous scan; visual highlighting with blue border + glow
- ✅ **STIG timeline with evidence**: Control detail drawer shows 4-column table (Date | Status | Confidence | Evidence/Reasoning) with full text, line breaks preserved, and row highlighting for changes
- ✅ **STIG status change validation**: AI requires concrete, file-cited evidence for status changes; automatically loads previous scan results (Web UI/local) or treats as fresh (CI); enhanced SYSTEM_PROMPT with validation rules
- ✅ **Timeline newest-first**: STIG control history sorted descending (most recent scans at top) for easier review
- ✅ **Evidence-based Code Quality scoring**: Changed from penalty-based (100 - deductions) to 0 + earned points; tools that don't run contribute 0 instead of 90
- ✅ **Fixed missing --pass CSS variable**: Added `--pass: #3fb950` for green score indicators
- ✅ **SonarQube graceful skip**: Optional SONAR_TOKEN; prints INFO when missing, creates status:"skipped" output, exits 0

### 🆕 Previous Updates (v3.3.0) - Metrics Overhaul & App Monitoring Classification
- ✅ **MTTR card**: Mean Time to Remediate displayed beside Fix Rate donut; shows overall average days, "N/A" when insufficient history, and fastest-remediating app pill
- ✅ **Stacked bar vulnerability trend chart**: replaces line chart; bars broken down by Critical/High/Medium/Low; hover tooltip shows app name + date + per-severity counts; click navigates to that app
- ✅ **Findings by Tool hover tooltip**: mousing over a bar shows the top contributing app; click navigates to that app's detail page
- ✅ **Collapsible + sortable Top CVEs table**: collapsed by default; sortable by CVE ID, severity, count, and affected apps
- ✅ **Collapsible + sortable Scan Frequency table**: collapsed by default; sortable by app name, total scans, first/last scan date; the History column is a horizontal heat strip (cell intensity = scans per day, colour = failed share) with a date axis
- ✅ **App monitoring classification**: each application can be toggled between **Continuous** (accent badge) and **Evaluation** (muted badge) from the Applications list and the Application detail page; classifications stored in `configuration/monitored-apps.json`
- ✅ **Metrics filtering by monitored apps**: when any apps are marked Continuous, the Metrics page filters all data (trend, tool counts, MTTR, CVEs, scan frequency) to those apps only; a notice with a "manage" link appears at the top of the page; if no apps are marked, all apps are included (backward compatible)
- ✅ **Suppressed findings in web UI**: scan detail page shows a collapsible Suppressed Findings section listing every rule from `.epyon-ignore.yml` with Type, Value/ID, Tool, Reason, Approved By, and Severity columns
- ✅ **Run Scan URL pre-fill**: "Run Scan" buttons on scan detail and app detail pages now pre-populate the GitHub URL field from `source_url`, registered app URL, or CI source
- ✅ **`source_url` persistence**: `jobs.py` saves the original GitHub/GitLab URL to `scan-metadata.json` at scan start; `parsers.py` reads it back and includes it in the scan API response

### 🆕 Previous Updates (v3.2.0) - STIG Sortable Table, SBOM Improvements & UI Fixes
- ✅ **STIG findings table sortable**: all columns (STIG #, Severity, Status, Confidence, Title) now sortable with click-to-toggle asc/desc; active column highlighted
- ✅ **STIG applicability accuracy**: `build_app_profile` now detects web frameworks, session/auth signals, UI files, and login/logout routes so session-management controls are correctly scoped
- ✅ **Interactive SBOM table**: sort, search, type filter, and path column
- ✅ **Suppressed findings section** in web UI
- ✅ **Run Scan URL pre-fill**
- ✅ **Scan pipeline visibility fixes**: Checkov output buffering, Docker VirtioFS mount failures
- ✅ **Deduplication of suppressed findings** across both dashboards

### 🆕 Previous Updates (v3.1.0) - HuggingFace Scanning Suite & STIG Confidence
- ✅ **Layer 20 — Comprehensive Model File Analysis** (`run-picklescan.py`): Multi-format scanner detects malicious code in pickle (`.pkl`, `.pth`, `.bin`), PyTorch JIT (`.pt`), ONNX (`.onnx`), TensorFlow SavedModel, and config files; identifies dangerous imports (subprocess, socket, eval), JIT exploits, operator injection, and obfuscation patterns (base64, hex escapes); outputs normalized findings array to `picklescan/picklescan-results.json`
- ✅ **Layer 21 — Model Card Compliance** (`run-modelcard-check.sh`): validates HuggingFace-style model cards against 10 documentation standards (required sections, YAML frontmatter fields, safetensors format recommendation); flexible pattern matching handles diverse card conventions
- ✅ **Layer 22 — Model Provenance & Threat Intelligence** (`run-model-provenance-check.py`): Validates model authenticity via blocklist matching (SHA256 hashes, compromised authors/repos in `ml-blocklist.json`), typosquatting detection (Levenshtein distance < 3), optional GPG signature verification, and HuggingFace reputation checks (requires `HF_TOKEN`); supports remote threat feeds via URL
- ✅ **Layer 23 — Inference Environment Security** (`run-inference-security-scan.sh`): Pure-bash static analysis of Dockerfile, docker-compose, and Kubernetes manifests for 25+ misconfigurations (privileged mode, root user execution, dangerous capabilities like SYS_ADMIN, missing `runAsNonRoot`, disabled AppArmor/seccomp); outputs findings to `inference-security/inference-security-results.json`
- ✅ **Layer 24 — ML Runtime Behavioral Analysis** (`run-ml-runtime-analysis.py`): **Opt-in only** — Sandboxed model loading in isolated Docker/Podman container with network disabled, read-only filesystem, and all capabilities dropped; monitors for network attempts, unauthorized file access, subprocess execution, and timeouts; resource-intensive (~1 minute per model); requires `RUN_ML_RUNTIME=true`. Supports sandboxing against a remote engine via `--docker-host`/`ML_RUNTIME_DOCKER_HOST` (or the standard `DOCKER_HOST` env var) for hosts without local container support.
- ✅ **Layer 7 — Compromised Source Detection** (`run-compromised-source-check.py`): Cross-references package manager configs (`.npmrc`, `pip.conf`, `pom.xml`, `go.mod`, etc.), container/Helm manifests, and SBOMs against a registry of disclosed artifact-repository compromises (`configuration/compromised-sources.json`, e.g. CVE-2026-82329 / OpenInfra Nordix Artifactory); rates each match `high`/`medium`/`low` confidence based on whether the reference was last modified inside the confirmed incident window (best-effort via `git log`); findings include the attack path, NIST 800-53 control IDs (CM-5, CM-8, SA-11, SA-12, SI-7, SR-3, SR-4, SR-11), and a remediation checklist (quarantine, hash/signature comparison, rebuild, credential rotation, evidence retention). No Docker required; auto-enables in `full`/`nightly`.
- ✅ **Layer 19 — PQC Readiness** (`run-pqc-readiness-scan.py`): Stdlib-only cryptographic inventory of source, config, PEM keys/certificates (via `openssl` when available) and dependency manifests. Flags quantum-vulnerable algorithms (RSA, DH, DSA, ECDH/X25519, ECDSA/EdDSA, AES-128) and weak legacy primitives (3DES, RC4, MD5/SHA-1, RSA < 2048), and records PQC adoption signals (ML-KEM, ML-DSA, SLH-DSA, hybrid TLS groups such as `X25519MLKEM768`, liboqs). Key-establishment findings (harvest-now-decrypt-later exposure) rate Medium, signatures Low; findings are advisory migration items, not CVEs, and are not synced to Jira. Outputs `pqc-readiness/pqc-readiness-results.json`, `cbom.cdx.json` (best-effort CycloneDX 1.6 CBOM) and `pqc-readiness-findings.md`; shown in the PQC Readiness card. No Docker required; auto-enables in `full`/`nightly`. Skip with `SKIP_PQC_READINESS=true` or `--skip-tools pqc`.
- ✅ **Layer 27 — Agent Preflight** (`run-agent-preflight-check.py`): Opt-in (`RUN_AGENT_PREFLIGHT=true`), stdlib-only, read-only and advisory (warnings never fail or block a scan). Reads `.epyon-preflight.yml` from the scanned repo and checks the authorization owner/expiry, declared environment, allowed targets (no wildcards or production hosts), allowed agent actions, rate limit and test window; optionally checks that `EPYON_WEBTEST_TARGET` is allowlisted and not an unlisted private/metadata address. Also reports credential variable names set in the environment (never values), committed `.env` files, CODEOWNERS and, with `GITHUB_TOKEN`, default-branch protection. Outputs `agent-preflight/agent-preflight-results.json` and `agent-preflight-findings.md`; shown in the Agent Preflight card. See `docs/scanning/AGENT_PREFLIGHT.md`.
- ✅ **`scan-huggingface.yml` workflow**: dedicated GitHub Actions entry-point for scanning HuggingFace model, Space, and dataset repositories; resolves HF URLs automatically by type; supports optional Garak LLM probing for model repos
- ✅ **`huggingface` scan mode**: new scan mode in `run-epyon-scan-ci.sh` that enables Layers 20–21 by default and skips irrelevant layers; added to all scan mode dropdowns
- ✅ **STIG confidence scoring**: each STIG control now receives an AI-generated confidence score (0–100) based on evidence quality, specificity, and certainty; displayed as color-coded badges in the web UI and appended to `.md`/`.cklb` findings
- ✅ **STIG JSON download**: the web UI offers `↓ findings.json` (all STIGs or one via `?slug=`) next to `.md`/`.cklb`, served by `GET /api/scans/{id}/stig-findings-json`
- ✅ **POA&M export**: scan detail has a POA&M card (roll-up tiles, `↓ POA&M.csv`, **View POA&M Inline** for the full table) (Open STIG controls + Critical/High CVEs, severity-SLA completion dates), served by `GET /api/scans/{id}/poam`. Every POA&M view shows its source scans; the per-application POA&M takes CVEs only from the latest full/nightly scan (never a partial quick scan), and a POA&M opened from a quick scan is flagged as incomplete SLA days per severity are configurable in the section (default 7/30/90/180) and each item's date can be set manually; both persist in `web/data/poam-config.json`. The **POA&M** nav page rolls items up per application (totals, severity, overdue) and **View POA&M** opens the full table on its own page
- ✅ **HF scan result cards in web UI**: scan detail view renders dedicated cards for picklescan (file count, infected list) and model card compliance (passed/failed/warned checks with per-finding detail)
- ✅ **Scan type labels**: scan history rows now show accurate type labels ("Hugging Face scan", "STIG scan", etc.) with HF-specific status badges (🥒 pickle safety, 📋 model card compliance)
- ✅ **Scan History tabs**: the application page groups scans into Full / Nightly, Quick, STIG and Other tabs (with counts) paginates at 15 per page, filters by From/To date, and opens on the tab holding the newest scan
- ✅ **Scan info panel on Run Scan page**: two-column layout shows which layers run for each scan mode, with API key notices for AI-powered layers

### 🆕 Previous Updates (v3.0.0) - CycloneDX SBOM & Supply Chain Security
- ✅ **CycloneDX SBOM at scan time**: `run-sbom-scan.sh` now outputs both `syft-json` and `cyclonedx-json` simultaneously — no silent post-hoc conversion failures
- ✅ **License compliance gate**: `check-severity-gate.sh` reads CycloneDX SBOM and fails the build on copyleft licenses (GPL, AGPL, SSPL, EUPL, CDDL, MPL, LGPL); configurable denied-license regex
- ✅ **Supply chain hash verification**: `verify-sbom-hashes.sh` cross-references SHA-256 of all `pkg:pypi` components against PyPI published digests; exits 2 on tampered packages; outputs `sbom/hash-verification.json`
- ✅ **Dependency lineage**: `generate-sbom-lineage.sh` builds parent→child dependency trees via `pipdeptree` (Python) and `npm ls` (Node.js); enriches the CycloneDX SBOM in-place with a `dependencies[]` array
- ✅ **VEX document management**: `run-vex.sh` creates, lists, and applies OpenVEX 0.2.0 justification documents; suppresses accepted false positives from Grype results
- ✅ **Consolidated SBOM panel**: all enrichment data (license compliance, lineage, hash verification, VEX) shown inline per-package within the SBOM dashboard accordion

### 🆕 Previous Updates (v2.9.0) - Dashboard Metrics Charts & Checkov Fix
- ✅ **Dual metrics charts**: dashboard now renders two separate panels — "90 Day Vulnerability Metrics" (stacked severity bars) and "PR Activity & CVE Discipline" (PR bars + net CVE change line with red/green data points)
- ✅ **PR/CVE discipline analysis**: Chart 2 story banner automatically diagnoses whether PR merges correlate with rising CVE counts; stat cards show 90d and 7d PR totals, net CVE change, and average CVE delta on PR days
- ✅ **Default branch auto-detection**: `epyon-scan.yml` queries the GitHub API to resolve the repo's actual default branch rather than assuming `main`
- ✅ **Checkov findings now counted**: fixed `jq` query in `generate-scan-findings-summary.sh` to handle Checkov 3.x array-format output; failures now correctly flow into `total_critical/high/medium/low`

### 🆕 Previous Updates (v2.8.0) - Cross-Scan Metrics
- ✅ **`get-scan-metrics.sh`**: aggregates findings across all local scan directories into a JSON time-series and color-coded terminal table, filterable by target, user, and date range
- ✅ **GitHub Actions fetch (`--from-github`)**: pulls metrics from `metrics-{scan_id}` artifacts via `gh` CLI; auto-detects repo from git remote; `--repos` supports multi-repo aggregation; `--fetch-legacy` handles pre-2.8.0 full-scan artifact zips
- ✅ **Lightweight metrics artifact per CI run**: `epyon-scan.yml` uploads a tiny `scan-metrics-row.jsonl` with 90-day retention so findings history outlives full-scan artifact expiry
- ✅ **Local metrics cache**: downloaded GitHub rows cached in `metrics/github-cache/` for fast repeat invocations

### 🆕 Previous Updates (v2.7.0) - Jira Integration & Garak Controls
- ✅ **Jira ticket creation for all four severity tiers**: critical, high, medium, and low findings each generate deduplicated Jira tickets
- ✅ **Jira deduplication**: existing open tickets are detected by label before creating new ones
- ✅ **Garak workflow controls**: `workflow_dispatch` exposes target type, model preset, and probe set as UI controls
- ✅ **Garak run summary**: CI step summary now includes Garak status, target, probe set, hit count, and exit code

### 🆕 Previous Updates (v2.6.x) - GitHub Actions Architecture
- ✅ **Sonar Project Key Auto-Derivation**: `scan-private-repo.yml` and `scan-public-repo.yml` now auto-derive a stable `SONAR_PROJECT_KEY` from `GITHUB_REPOSITORY` when the Actions variable is not set — no manual configuration required
- ✅ **Subdirectory-Aware Sonar Keys**: Monorepo subdirectory scans produce unique, sanitized project keys (e.g., `owner_repo_apps_api`)
- ✅ **Branch/PR Context**: Workflows export `SONAR_BRANCH`, `SONAR_PR_BRANCH`, and `SONAR_PR_BASE` for scanner context
- ✅ **Sonar Project Name**: Workflows now set `SONAR_PROJECT_NAME` for human-readable display in SonarQube

### 🆕 Previous Updates (v2.4) - Complete Scan Isolation
- ✅ **Removed Centralized Reports**: Eliminated `reports/` directory entirely
- ✅ **Full Scan Isolation**: All outputs contained in `scans/{scan_id}/` structure
- ✅ **Self-Contained Dashboards**: Each scan has its own dashboard and consolidated reports
- ✅ **Historical Preservation**: Scans remain independent for compliance and trending
- ✅ **Parallel Scan Support**: Multiple scans can run simultaneously without conflicts
- ✅ **Audit Trail Ready**: Complete isolation enables proper security audit trails
- ✅ **Script Cleanup**: Removed 8 obsolete scripts referencing old reports/ structure
- ✅ **Template Updates**: `scan-directory-template.sh` enforces scan isolation

### 🏆 **Scan Isolation Benefits**
| Feature | Before (v2.3) | After (v2.4) | Impact |
|---------|--------|-------|---------|-------|
| **Output Location** | Centralized `reports/` | Isolated `scans/{scan_id}/` | **Complete Isolation** |
| **Scan Independence** | Shared directories | Fully self-contained | **Audit Ready** |
| **Dashboard Location** | Central `reports/` | Per-scan dashboards | **Historical Analysis** |
| **Parallel Scans** | Possible conflicts | No conflicts | **Truly Parallel** |
| **Multi-Scan Support** | Same output paths | Isolated directories | **Unlimited Concurrent** |
| **Cleanup** | Complex selective deletion | Delete entire scan dir | **Simple Management** |
| **Compliance** | Difficult to track | Complete audit trail | **Regulation Ready** |

**🎯 Achievement**: **Complete scan isolation architecture** - Each security scan is fully self-contained with its own outputs, dashboard, and reports. Enables true parallel scanning, complete audit trails, and historical compliance tracking.

## 📊 Security Dashboard Access

### Scan-Specific Dashboards
**Location:** `scans/{scan_id}/consolidated-reports/dashboards/security-dashboard.html`

#### Quick Access Methods
```bash
# Method 1: Open latest scan dashboard
LATEST_SCAN=$(ls -t scans/ | head -1)
open scans/$LATEST_SCAN/consolidated-reports/dashboards/security-dashboard.html

# Method 2: Open specific scan dashboard
open scans/comet_rnelson_2025-11-25_09-40-22/consolidated-reports/dashboards/security-dashboard.html

# Method 3: List all scan dashboards
find scans/ -name "security-dashboard.html" | sort -r
```

#### Dashboard Features
✅ **Interactive Overview** - Visual status of all security tools  
✅ **Expandable Sections** - Click to view detailed findings  
✅ **Severity Badges** - Critical, High, Medium, Low indicators  
✅ **Tool-Specific Details** - Per-tool vulnerability breakdowns  
✅ **Self-Contained** - Each scan has its own complete dashboard  
✅ **Historical Analysis** - Compare dashboards across scan runs  
✅ **Graceful Degradation** - Tools show skip status when not configured

#### Understanding Dashboard Status Messages

| Message | Meaning | Action |
|---------|---------|--------|
| **"No [Tool] data available"** | Tool was not run or skipped due to missing configuration | Check scan logs or ensure tool prerequisites are met |
| **"SonarQube Analysis Skipped"** | `.env.sonar` not found or authentication not provided | Create `.env.sonar` with credentials to enable |
| **"✅ Analysis complete"** | Tool ran successfully | Review findings in expandable section |
| **"❌ [Count] findings"** | Tool found security issues | Expand section to see details |

**Common Skip Reasons:**
- **SonarQube**: No `.env.sonar` file or missing `SONAR_TOKEN`
- **Helm**: No `Chart.yaml` found in target directory
- **All tools**: Missing `SCAN_DIR` environment variable (if running standalone)
- **All tools**: Docker not running or not available  

#### Scan Management
```bash
# List recent scans
ls -lt scans/ | head -5

# Compare two scans
diff scans/scan1/consolidated-reports/dashboards/security-dashboard.html \
     scans/scan2/consolidated-reports/dashboards/security-dashboard.html

# Archive old scans
tar -czf archive.tar.gz scans/comet_rnelson_2025-11-*

# Remove scans older than 30 days
find scans/ -type d -mtime +30 -name "*_rnelson_*" -exec rm -rf {} \;
```

---

## 🔧 Troubleshooting

### Docker Permission Denied / "Cannot connect to Docker daemon"

**Symptom**: Error messages like:
- `permission denied while trying to connect to the Docker daemon socket`
- `Cannot connect to the Docker daemon at unix:///var/run/docker.sock`
- Scripts report "Container runtime not responding"

**Cause**: Your user doesn't have permission to access the Docker socket

**Solution**:

1. **Add your user to the docker group** (one-time setup):
   ```bash
   sudo usermod -aG docker $USER
   ```

2. **Activate the group membership** (choose one):
   ```bash
   # Option A: Log out and log back in (recommended)
   # Just log out of your Linux session completely, then log back in
   
   # Option B: Open a new terminal session
   # Close this terminal and open a new one
   
   # Option C: Refresh current session (advanced)
   exec su -l $USER
   ```

3. **Verify it works**:
   ```bash
   # Check your groups include 'docker'
   groups
   
   # Test Docker access (should work without sudo)
   docker info
   
   # Run the runtime check
   ./scripts/shell/check-docker-runtime.sh
   ```

**Temporary Workaround** (until you refresh your session):
```bash
# Run scripts with sudo
sudo ./scripts/shell/run-trivy-scan.sh /path/to/project
```

**Alternative**: Use Podman instead of Docker:
```bash
# Install Podman (rootless container runtime)
sudo apt update && sudo apt install -y podman

# Scripts will auto-detect and use Podman
./scripts/shell/check-docker-runtime.sh
```

### Dashboard Shows "No Data Available"

If a security tool shows "No data available" in the dashboard, check:

1. **Scan Logs**: Look in `scans/{scan_id}/[tool]/` for scan logs
2. **Docker Status**: Ensure Docker is running (`docker info`)
3. **Tool Configuration**: 
   - SonarQube requires `.env.sonar` with credentials
   - Helm requires `Chart.yaml` in target directory
4. **Scan Type**: Some tools only run with specific scan types (e.g., `full` vs `quick`)
5. **Manual Check**: Try running the tool individually:
   ```bash
   TARGET_DIR="/path/to/project" ./scripts/shell/run-[tool]-scan.sh
   ```

### SonarQube Skipped

**Symptom**: Dashboard shows "SonarQube Analysis Skipped"  
**Cause**: No `.env.sonar` configuration file found  
**Solution**:
```bash
# Create .env.sonar in one of these locations:
# 1. Project directory: /path/to/project/.env.sonar
# 2. Home directory: ~/.env.sonar

cat > ~/.env.sonar << 'EOF'
export SONAR_HOST_URL='https://your-sonarqube-server.com'
export SONAR_TOKEN='your_token_here'
EOF

# Re-run the scan
./scripts/shell/run-target-security-scan.sh "/path/to/project" full
```

### Tool Won't Run

**Check Prerequisites**:
```bash
# Verify Docker is running
docker info

# Check Docker images
docker images | grep -E "trivy|grype|clamav|checkov"

# Test Docker pull access
docker pull anchore/grype:latest

# Verify scan directory structure
echo "SCAN_DIR should be set: ${SCAN_DIR}"
ls -la "${SCAN_DIR}"
```

### Getting Detailed Logs

Each tool writes detailed logs to its subdirectory:
```bash
# Find your latest scan
LATEST_SCAN=$(ls -td scans/*/ 2>/dev/null | head -n 1)

# View tool-specific logs
cat "${LATEST_SCAN}trivy/trivy-scan.log"
cat "${LATEST_SCAN}grype/grype-scan.log"  
cat "${LATEST_SCAN}sonar/sonar-scan.log"

# Check for errors
grep -i error "${LATEST_SCAN}"*/scan.log
```
