# Quartz-Evaluator GitHub Actions Integration

Automated security scanning for your repositories using GitHub Actions.

## 🚀 Quick Start

### Option 1: Scan Your Own Repository

Add Quartz-Evaluator to your repository to automatically scan on every push and PR:

1. **Download the workflow file** to your repository:
   ```bash
   # In your repository directory
   mkdir -p .github/workflows
   
   # If MetroStar/epyon is public:
   curl -o .github/workflows/epyon-security-scan.yml \
     https://raw.githubusercontent.com/MetroStar/epyon/main/.github/workflows/scan-private-repo.yml
   
   # If MetroStar/epyon is private, clone and copy:
   git clone https://github.com/MetroStar/epyon.git /tmp/epyon
   cp /tmp/epyon/.github/workflows/scan-private-repo.yml .github/workflows/epyon-security-scan.yml
   rm -rf /tmp/epyon
   ```

2. **Commit and push**:
   ```bash
   git add .github/workflows/epyon-security-scan.yml
   git commit -m "Add Epyon security scanning"
   git push
   ```

3. **View results** in the Actions tab of your repository

**How it works:**
- The workflow checks out **both** your repo and Quartz-Evaluator
- Quartz-Evaluator scans your repository code
- Results are uploaded as artifacts
- PRs get automatic security comments

### Option 2: Scan External Repositories

Use Quartz-Evaluator as a centralized security scanning service:

1. Go to **Actions** → **Scan External Repository**
2. Click **Run workflow**
3. Enter the Git repository URL
4. **Optional**: Enter subdirectory path (for monorepos - e.g., `apps/api`)
5. Select scan mode (quick/full/stig)
6. View results in artifacts

**Subdirectory Scanning (NEW):**
- Scan specific directories within large repositories
- Uses git sparse-checkout for faster cloning
- Perfect for monorepos with multiple applications
- Example: `apps/sapphire-splunk/sapphire-ai-api`

## 📋 Workflows

### 1. Private Security Scan (`scan-private-repo.yml`)

Scheduled and manual scanning for private repositories.

**Triggers:**
- Scheduled full scans Monday-Saturday at 2 AM UTC
- Scheduled STIG scan Sunday at 2 AM UTC
- Manual dispatch with `quick`, `full`, or `stig`

**Features:**
- Full reusable Quartz-Evaluator workflow integration
- Optional subdirectory scans for monorepos
- Artifacts, summaries, and findings reports
- STIG-only schedule support via `stig` mode

### 2. Security Scan (`security-scan.yml`)

Automatically scans your repository on push, PR, or schedule.

**Triggers:**
- Push to `main` or `develop`
- Pull requests to `main` or `develop`
- Daily at 2 AM UTC
- Manual dispatch

**Features:**
- ✅ Runs full Quartz-Evaluator security suite
- ✅ Uploads dashboard and reports as artifacts
- ✅ Posts summary to PR comments
- ✅ Fails build on critical vulnerabilities
- ✅ Generates GitHub Step Summary

**Artifacts:**
- `security-dashboard` - Interactive HTML dashboard
- `security-reports-html` - HTML formatted reports
- `security-reports-markdown` - Markdown summaries
- `security-reports-csv` - CSV exports
- `security-raw-data` - Raw JSON data

### 2. Scan External Repository (`scan-external-repo.yml`)

Manually scan any Git repository.

**Usage:**
1. Navigate to Actions tab
2. Select "Scan External Repository"
3. Click "Run workflow"
4. Enter repository URL (e.g., `https://github.com/owner/repo.git`)
5. Select scan mode

**Artifacts:**
- `external-repo-security-scan` - Complete scan results (90 day retention)

## 🛡️ Security Features

### Scanners Included
- **Trivy** - Container and dependency vulnerabilities
- **Grype** - Software composition analysis
- **TruffleHog** - Secret detection
- **Checkov** - Infrastructure as Code security
- **ClamAV** - Malware detection
- **Xeol** - End-of-life detection
- **Syft** - SBOM generation
- **SonarQube** - Code quality analysis

### Severity Thresholds
- **Critical** - Build fails automatically
- **High** - Warning in PR comments
- **Medium/Low** - Tracked in reports

## 🔧 Configuration

### Build Gates (Severity Thresholds)

Control when the workflow should fail based on security findings:

**Default behavior:**
- Fails at 11 critical vulnerability findings or 51 high findings after suppressions.
- Malware and secrets are zero-tolerance regardless of the vulnerability thresholds.
- ℹ️ Reports **Medium** and **Low** findings
- ℹ️ **Container vulnerabilities excluded** from build failures (informational only)

**Container Exclusion Logic:**
- ❌ **Excluded from gates**: Grype image scans, Trivy base image scans
- ✅ **Included in gates**: Grype SBOM scans, Trivy filesystem scans, TruffleHog secrets, Checkov IaC
- **Rationale**: Base image vulnerabilities often outside developer control; focus on remediable issues

**Customization Options:**

Callers of `epyon-scan.yml` can configure:
- `fail_on_critical` - Fail build on critical findings (default: true).
  `false` also turns off the malware and secret check.
- `fail_on_high` - Fail build on high findings (default: true)
- `critical_threshold` and `high_threshold` - First unsuppressed count that
  fails. Pass a quoted positive integer of at most nine digits, such as `'1'`
  for zero tolerance. Omit the inputs to keep the scanner defaults.
- `warning_only` - Report all findings without failing build (default: false)

**Warning-Only Mode:**
Set `warning_only: true` to:
- ✅ Run all security scans
- ✅ Generate complete reports and dashboards
- ✅ Upload all artifacts
- ❌ Never fail the build regardless of findings
- **Use case**: Initial adoption, exploratory scans, informational reports

**Example caller job:**

```yaml
jobs:
  security-scan:
    uses: MetroStar/epyon/.github/workflows/epyon-scan.yml@<pinned-sha>
    with:
      scan_mode: full
      fail_on_critical: true   # default: true
      fail_on_high: true       # default: true
      high_threshold: '1'      # fail on the first unsuppressed HIGH
      warning_only: false      # default: false
```

The workflow sets its gate environment from these inputs; a caller's own
`env:` block does not reach the called workflow.

**Caller Settings:**
- `epyon-scan.yml` applies whatever its caller passes, on every trigger the
  caller uses (push, pull request, schedule or manual dispatch). Set the gate
  inputs in the `with:` block of the calling job.
- `security-scan-template.yml` passes `fail_on_critical: true`,
  `fail_on_high: true` and `warning_only: false`, and leaves the thresholds at
  the scanner defaults.

**Gate limits (IRIS-3376, approved by Ronnie Nelson):** up to 10 critical vulnerabilities and up to 50 high findings pass, counted separately (`CRITICAL_THRESHOLD=11`, `HIGH_THRESHOLD=51`; the gate fails at or above the threshold). Any malware or secret detection still fails the gate.

**Security Rationale:** Keep strict settings on the checks that protect your default branch so vulnerable code cannot reach production. Use `warning_only: true` for exploratory scans or initial adoption.

**What's Checked:**
- 🔴 **Critical**: CVE vulnerabilities, exposed secrets, critical IaC misconfigurations
- 🟠 **High**: High-severity CVEs, failed security checks
- 🟡 **Medium/Low**: Tracked but don't fail builds by default

### Scan Modes

**Quick Mode** (`quick`)
- Fast scan for immediate feedback
- Essential security checks only
- ~2-5 minutes

**Full Mode** (`full`) - Default
- Comprehensive security analysis
- All scanners enabled
- ~10-20 minutes

**STIG Mode** (`stig`)
- Runs only Layer 26 (STIG Compliance Assessment)
- Used for focused compliance assessment
- Also used by weekly scheduled STIG runs

### Subdirectory Scanning (Monorepo Support)

**NEW**: Scan specific directories within repositories, perfect for monorepos.

**For Private Repositories (scan-private-repo.yml):**

Add subdirectory parameter when running manually:
1. Go to **Actions** → **Private Security Scan**
2. Click **Run workflow**
3. Enter subdirectory path (e.g., `apps/api`, `services/auth`)
4. Leave empty to scan entire repository

**For External Repositories (scan-public-repo.yml):**

The workflow now accepts a subdirectory input:
1. Go to **Actions** → **Scan External Repository**
2. Enter repository URL: `https://github.com/MetroStar/sapphire.git`
3. Enter subdirectory: `apps/sapphire-splunk/sapphire-ai-api`
4. Click **Run workflow**

**How It Works:**
- Uses git sparse-checkout for efficient cloning
- Only downloads files in specified subdirectory
- Scan results named after subdirectory (not full repo)
- Example: `sapphire-ai-api_user_2026-02-06` instead of `sapphire_user_2026-02-06`

**Benefits:**
- 🚀 **Faster**: 50-90% faster clone times for large monorepos
- 💾 **Less storage**: Only downloads needed files
- 🎯 **Focused findings**: Security results for specific component
- 📊 **Better tracking**: Track security trends per application

**SonarQube Project Keys (Monorepo):**

When `SONAR_PROJECT_KEY` is not set as an Actions variable, project keys are auto-derived:
- Full-repo scan → `owner_repo`
- Subdirectory `apps/api` → `owner_repo_apps_api`

Set the `SONAR_PROJECT_KEY` variable in **Settings → Secrets and variables → Actions → Variables** to override auto-derivation.

**Use Cases:**
```yaml
# Microservices monorepo
Repository: https://github.com/company/platform.git
Subdirectory: services/auth-service

# Multi-app repository
Repository: https://github.com/company/apps.git
Subdirectory: mobile-app

# Nested structure
Repository: https://github.com/MetroStar/sapphire.git
Subdirectory: apps/sapphire-splunk/sapphire-ai-api
```

### Customize Workflow

Edit `.github/workflows/security-scan.yml`:

```yaml
env:
  SCAN_MODE: full  # Change default mode
  
  # Fail on high severity (not just critical)
  FAIL_ON_HIGH: true
```

### Schedule Changes

Modify the cron schedule:

```yaml
schedule:
  - cron: '0 2 * * *'  # Daily at 2 AM UTC
  # - cron: '0 */6 * * *'  # Every 6 hours
  # - cron: '0 0 * * 1'  # Weekly on Monday
```

## 📊 Viewing Results

### In Pull Requests
Quartz-Evaluator automatically comments on PRs with:
- Severity summary
- Executive summary (expandable)
- Links to detailed artifacts

### In Actions Tab
1. Go to **Actions** in your repository
2. Click on the workflow run
3. Scroll to **Artifacts** section
4. Download any report package

### Dashboard Access
1. Download `security-dashboard` artifact
2. Extract and open `index.html`
3. Navigate to full dashboard

## 🔐 Permissions Required

The workflow needs these permissions:

```yaml
permissions:
  contents: read          # Read repository code
  pull-requests: write    # Comment on PRs
  security-events: write  # Upload SARIF results
  issues: write          # Create issues for findings
```

## 🚫 Excluding Files

Create `.epyonignore` in your repository root:

```
# Ignore test data
tests/fixtures/**
data/samples/**

# Ignore build outputs
dist/**
build/**

# Ignore dependencies
node_modules/**
vendor/**
```

## 📈 Advanced Usage

### Matrix Scanning

Scan multiple branches or configurations:

```yaml
strategy:
  matrix:
    branch: [main, develop, staging]
    scan_mode: [quick, full]
```

### Conditional Scanning

Only scan on specific conditions:

```yaml
- name: Run Scan
  if: contains(github.event.head_commit.message, '[security-scan]')
  run: ./scripts/shell/run-target-security-scan.sh
```

### Jira Ticket Creation

Quartz-Evaluator defaults to manual Jira creation. In the web UI, open a scan and select **Jira Review** to choose the vulnerability, misconfiguration, secret, and ML/AI findings that should become tickets.

**Required web service environment variables:**

| Secret | Description |
|--------|-------------|
| `JIRA_BASE_URL` | Jira Cloud base URL, e.g. `https://yourcompany.atlassian.net` |
| `JIRA_USER_EMAIL` | Email address associated with your Jira API token |
| `JIRA_API_TOKEN` | [Jira Cloud personal API token](https://id.atlassian.com/manage-profile/security/api-tokens) |
| `JIRA_PROJECT_KEY` | Project key in uppercase, e.g. `SAP` |

**Behavior:**
- Suppressed findings are visible but cannot be selected.
- Jira credentials are global, while each application can set its own project key from the scan's **Jira Review** screen. The Settings project key is used as a fallback.
- Stable finding fingerprints prevent duplicate tickets and make retries idempotent.
- Tracked tickets close when remediated and reopen if the finding recurs.
- Ticket creation is unavailable if `JIRA_*` secrets are absent.
- Service credentials cannot be entered in the Settings page or stored in JSON configuration files. Inject `JIRA_API_TOKEN`, `GH_PAT`/`GITHUB_TOKEN`, `OPENAI_API_KEY`, and `NVD_API_KEY` when starting the Quartz-Evaluator web service.
- GitHub Secrets cannot be read back through the API; an Actions job must map `${{ secrets.JIRA_API_TOKEN }}` and `${{ secrets.EPYON_GH_PAT }}` into the server process environment.

**Optional inputs:**
- `jira_issue_type` — Jira issue type for created tickets (default: `Bug`)

### Custom Notifications

Send results to Slack, Teams, or email:

```yaml
- name: Notify Slack
  if: steps.check-severity.outputs.has_issues == 'true'
  uses: slackapi/slack-github-action@v1
  with:
    payload: |
      {
        "text": "Security issues found in ${{ github.repository }}"
      }
```

## 🐛 Troubleshooting

### Scan Fails to Start

**Problem:** Docker daemon not available

**Solution:** Ensure `docker/setup-buildx-action@v3` is included

### No Artifacts Generated

**Problem:** Scan directory not found

**Solution:** Check that scan completed successfully in logs

### Dashboard Doesn't Open

**Problem:** CORS restrictions on local files

**Solution:** Use the provided index.html or serve via HTTP server

### Out of Disk Space

**Problem:** Large repository or many dependencies

**Solution:** Use `quick` mode or increase runner disk space

## 🎯 Best Practices

1. **Start with Quick Mode** - Get familiar with results
2. **Enable Branch Protection** - Require passing scans before merge
3. **Review Weekly** - Check scheduled scan results regularly
4. **Baseline Scans** - Track security improvements over time
5. **Custom Exceptions** - Document and justify any ignored findings

## 📚 Resources

- [Quartz-Evaluator Documentation](../docs/)
- [Scan Directory Architecture](../docs/architecture/SCAN_DIRECTORY_ARCHITECTURE.md)
- [Score Card Guide](../docs/compliance/SCORE_CARD_GUIDE.md)
- [Security Review & Test Coverage](../docs/compliance/SECURITY_REVIEW_AND_TEST_COVERAGE.md)

## 🤝 Contributing

Found an issue or want to improve the workflows? Open an [issue](https://github.com/MetroStar/epyon/issues) or a pull request using the [pull request template](pull_request_template.md).

## 📄 License

See [LICENSE.md](../LICENSE.md)
