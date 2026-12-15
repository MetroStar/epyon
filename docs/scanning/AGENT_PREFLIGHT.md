# Agent Preflight Policy Check (Layer 27)

Read-only, **advisory** checks to run before an AI agent — or any tool doing active,
agent-assisted web testing — is given access to a repository or a running target.
Warnings never fail or block a scan; they are items for a human to act on.

## Enabling

| Where | How |
|---|---|
| CI / local | `RUN_AGENT_PREFLIGHT=true` (force off with `SKIP_AGENT_PREFLIGHT=true`) |
| Intended web target | `EPYON_WEBTEST_TARGET=https://staging.example.com` |
| Standalone | `python3 scripts/shell/run-agent-preflight-check.py --target . --scan-dir out --app-name myapp [--web-target URL]` |

Output: `agent-preflight/agent-preflight-results.json` and `agent-preflight-findings.md`
in the scan directory, shown as the **Agent Preflight** card in the web UI and dashboard.

## Policy file

Place `.epyon-preflight.yml` (or `.yaml` / `.json`) in the root of the scanned repository:

```yaml
owner: security-team@example.com      # who authorised agent testing
expires: 2027-01-31                   # authorization lapses on this date
environment: staging                  # not production
allowed_targets:                      # hosts, wildcards (fnmatch) or CIDRs
  - staging.example.com
  - 10.20.0.0/24
allowed_actions: [read-only, active-testing]   # read-only | active-testing | write | destructive
max_requests_per_second: 5
test_window: "Mon-Fri 22:00-06:00 UTC"
```

Quote a lone `*` (`"*"`), otherwise YAML reads it as an alias. Without PyYAML, a small
built-in parser handles the flat structure shown above.

## Checks

| Check | Warns when |
|---|---|
| `policy_present` | no policy file, or it cannot be parsed |
| `policy_owner` | no `owner` |
| `policy_expiry` | missing, invalid or past `expires` |
| `policy_environment` | missing, or looks like production |
| `allowed_targets` | empty, unrestricted (`*`, `0.0.0.0/0`) or production-looking |
| `target_authorized` | the web target is not allowlisted, or is allowlisted but loopback/private/link-local (skipped when no target is given) |
| `allowed_actions` | none, unknown, or `write`/`destructive` allowed |
| `rate_limit`, `test_window` | not declared |
| `env_secrets` | credential variables (`JIRA_API_TOKEN`, `GITHUB_TOKEN`, `GH_PAT`, `OPENAI_API_KEY`, `NVD_API_KEY`, …) are set. Only names are reported, never values |
| `env_files` | a `.env*` file (other than `.example`/`.template`/`.sample`) is in the repo |
| `codeowners` | no `CODEOWNERS` |
| `branch_protection` | default branch unprotected or without required reviews (skipped without `GITHUB_TOKEN` + `GITHUB_REPOSITORY`) |

Each check is `pass`, `warn` or `skipped`; the overall result is `warn` if any check warns.
