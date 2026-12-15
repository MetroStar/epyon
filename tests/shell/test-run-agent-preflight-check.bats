#!/usr/bin/env bats
# Tests for Layer 27 — Agent Preflight (run-agent-preflight-check.sh / .py)

SCRIPT_DIR="${BATS_TEST_DIRNAME}/../../scripts/shell"
BASH_SCRIPT="$SCRIPT_DIR/run-agent-preflight-check.sh"
PY_SCRIPT="$SCRIPT_DIR/run-agent-preflight-check.py"

setup() {
    export TEST_OUTPUT_DIR="$(mktemp -d)"
    export REPO="$(mktemp -d)"
    unset JIRA_API_TOKEN GITHUB_TOKEN GH_PAT OPENAI_API_KEY NVD_API_KEY DOCKERHUB_TOKEN \
          ANTHROPIC_API_KEY AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN GITHUB_REPOSITORY EPYON_WEBTEST_TARGET
}

teardown() {
    rm -rf "$TEST_OUTPUT_DIR" "$REPO"
}

run_check() {
    python3 "$PY_SCRIPT" --target "$REPO" --scan-dir "$TEST_OUTPUT_DIR" --app-name t "$@"
}

query() {
    python3 -c "import json; d=json.load(open('$TEST_OUTPUT_DIR/agent-preflight-results.json')); $1"
}

status_of() {
    query "print({c['id']: c['status'] for c in d['checks']}['$1'])"
}

good_policy() {
    cat > "$REPO/.epyon-preflight.yml" <<EOF
owner: sec@example.com
expires: 2999-01-31
environment: staging
allowed_targets:
  - staging.example.com
  - 10.20.0.0/24
allowed_actions: [read-only, active-testing]
max_requests_per_second: 5
test_window: "Mon-Fri 22:00-06:00 UTC"
EOF
    mkdir -p "$REPO/.github"
    echo "* @sec" > "$REPO/.github/CODEOWNERS"
}

@test "agent preflight: --help works and syntax is valid" {
    run "$BASH_SCRIPT" --help
    [ "$status" -eq 0 ]
    [[ "$output" =~ "Layer 27" ]]
    run bash -n "$BASH_SCRIPT"
    [ "$status" -eq 0 ]
}

@test "agent preflight: missing policy warns but exits 0" {
    run run_check
    [ "$status" -eq 0 ]
    run query "print(d['overall'], d['mode'], d['policy_file'])"
    [ "$output" = "warn advisory None" ]
    run status_of policy_present
    [ "$output" = "warn" ]
}

@test "agent preflight: complete policy passes every check" {
    good_policy
    run run_check
    [ "$status" -eq 0 ]
    run query "print(d['overall'], d['summary']['warnings'])"
    [ "$output" = "pass 0" ]
}

@test "agent preflight: expired policy warns" {
    good_policy
    sed -i.bak 's/2999-01-31/2000-01-01/' "$REPO/.epyon-preflight.yml"
    run run_check
    run status_of policy_expiry
    [ "$output" = "warn" ]
}

@test "agent preflight: web target must be allowlisted" {
    good_policy
    run run_check --web-target https://other.example.org
    run status_of target_authorized
    [ "$output" = "warn" ]
    run run_check --web-target https://staging.example.com
    run status_of target_authorized
    [ "$output" = "pass" ]
}

@test "agent preflight: allowlisted private address still warns" {
    good_policy
    run run_check --web-target http://10.20.0.5:8080
    run status_of target_authorized
    [ "$output" = "warn" ]
}

@test "agent preflight: wildcard targets, production environment and destructive actions warn" {
    good_policy
    sed -i.bak 's/staging.example.com/"*"/; s/environment: staging/environment: production/; s/\[read-only, active-testing\]/[destructive]/' "$REPO/.epyon-preflight.yml"
    run run_check
    run status_of allowed_targets
    [ "$output" = "warn" ]
    run status_of policy_environment
    [ "$output" = "warn" ]
    run status_of allowed_actions
    [ "$output" = "warn" ]
}

@test "agent preflight: reports credential variable names, never values" {
    good_policy
    JIRA_API_TOKEN="super-secret-value" run run_check
    [ "$status" -eq 0 ]
    run status_of env_secrets
    [ "$output" = "warn" ]
    run grep -rq "super-secret-value" "$TEST_OUTPUT_DIR"
    [ "$status" -ne 0 ]
    grep -q "JIRA_API_TOKEN" "$TEST_OUTPUT_DIR/agent-preflight-results.json"
}

@test "agent preflight: committed .env warns, .env.example does not" {
    good_policy
    touch "$REPO/.env.example"
    run run_check
    run status_of env_files
    [ "$output" = "pass" ]
    touch "$REPO/.env"
    run run_check
    run status_of env_files
    [ "$output" = "warn" ]
}

@test "agent preflight: malformed policy warns instead of crashing" {
    echo '{not json' > "$REPO/.epyon-preflight.json"
    run run_check
    [ "$status" -eq 0 ]
    run status_of policy_present
    [ "$output" = "warn" ]
}

@test "agent preflight: parser exposes agent_preflight block" {
    good_policy
    python3 "$PY_SCRIPT" --target "$REPO" --scan-dir "$TEST_OUTPUT_DIR/agent-preflight" --app-name t
    cd "${BATS_TEST_DIRNAME}/../../web"
    run python3 -c "
from pathlib import Path
from api.parsers import parse_agent_preflight_dir
r = parse_agent_preflight_dir(Path('$TEST_OUTPUT_DIR'))
print(r['overall'], r['summary']['warnings'], len(r['checks']) > 5)"
    [ "$status" -eq 0 ]
    [[ "$output" =~ "pass 0 True" ]]
}
