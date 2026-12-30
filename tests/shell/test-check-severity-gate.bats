#!/usr/bin/env bats

# Unit tests for check-severity-gate.sh

SCRIPT_DIR="${BATS_TEST_DIRNAME}/../../scripts/shell"
SCRIPT_PATH="${SCRIPT_DIR}/check-severity-gate.sh"

@test "check-severity-gate.sh exists and is executable" {
    [ -f "$SCRIPT_PATH" ]
    [ -x "$SCRIPT_PATH" ]
}

@test "check-severity-gate.sh has proper shebang" {
    head -n 1 "$SCRIPT_PATH" | grep -q "^#!/bin/bash"
}

@test "check-severity-gate.sh defines color variables" {
    grep -q "RED=\|GREEN=\|YELLOW=" "$SCRIPT_PATH"
}

@test "check-severity-gate.sh checks severity thresholds" {
    grep -q "CRITICAL\|HIGH\|MEDIUM\|severity" "$SCRIPT_PATH"
}

@test "check-severity-gate.sh processes scan results" {
    grep -q "scan.*results\|json" "$SCRIPT_PATH"
}

@test "check-severity-gate.sh enforces quality gates" {
    grep -q "gate\|threshold\|limit\|max" "$SCRIPT_PATH"
}

@test "check-severity-gate.sh exits with appropriate codes" {
    grep -q "exit 0\|exit 1" "$SCRIPT_PATH"
}

@test "check-severity-gate.sh counts findings by severity" {
    grep -q "count\|total\|number" "$SCRIPT_PATH"
}

@test "check-severity-gate.sh provides gate validation" {
    grep -q "pass\|fail\|exceed\|breach" "$SCRIPT_PATH" || grep -q "gate" "$SCRIPT_PATH"
}

@test "check-severity-gate.sh suppresses identified findings by package version" {
        local scan_dir
        scan_dir=$(mktemp -d)
        local target_dir
        target_dir=$(mktemp -d)

        printf '%s\n' \
            'ignores:' \
            '  - type: package' \
            '    value: netty-handler@4.1.136.Final' \
            '    reason: Waiting for updated image' \
            '    approved_by: rnelson' \
            '    expires: "2026-12-31"' \
            > "$target_dir/.epyon-ignore.yml"
        cat > "$scan_dir/security-findings-summary.json" << 'EOF'
{
    "critical_findings": [{
        "tool": "trivy",
        "vulnerability_id": "GHSA-c4c3-7fpv-j4q5",
        "package_name": "netty-handler",
        "package_version": "4.1.136.Final"
    }],
    "high_findings": [],
    "medium_findings": [],
    "low_findings": [],
    "summary": {}
}
EOF

        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" WARNING_ONLY=true "$SCRIPT_PATH"
        [ "$status" -eq 0 ]

        run jq -e '.critical_findings | length == 0' "$scan_dir/security-findings-filtered.json"
        [ "$status" -eq 0 ]

        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh filters fingerprints larger than a command-line argument" {
        local scan_dir target_dir target_path
        scan_dir=$(mktemp -d)
        target_dir=$(mktemp -d)
        target_path="registry.example.com/$(printf '%0140000d' 1)"

        cat > "$target_dir/.epyon-ignore.yml" << 'EOF'
ignores:
  - type: package
    value: large-list-package@1.0.0
    reason: Large suppression-list regression test
    approved_by: test
    expires: "2099-12-31"
EOF

        {
                printf '{\n  "critical_findings": [\n'
                printf '    {"tool":"trivy","vulnerability_id":"CVE-2099-0001","package_name":"large-list-package","package_version":"1.0.0","target":"%s"}' "$target_path"
                printf '\n  ],\n  "high_findings": [],\n  "medium_findings": [],\n  "low_findings": [],\n  "summary": {}\n}\n'
        } > "$scan_dir/security-findings-summary.json"

        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" WARNING_ONLY=true "$SCRIPT_PATH"
        [ "$status" -eq 0 ]
        [[ "$output" != *"Could not create filtered findings"* ]]

        run jq -e '.critical_findings | length == 0' "$scan_dir/security-findings-filtered.json"
        [ "$status" -eq 0 ]

        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh fails when filtered findings cannot be generated" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d)
        target_dir=$(mktemp -d)
        printf '{ invalid json' > "$scan_dir/security-findings-summary.json"

        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" WARNING_ONLY=true "$SCRIPT_PATH"
        [ "$status" -ne 0 ]
        [[ "$output" == *"Could not filter security findings; refusing to count raw results"* ]]
        [[ "$output" != *"Could not create filtered findings"* ]]

        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh does not apply Epyon's own .epyon-ignore.yml to a target without one" {
        # Epyon's repo-root ignore file belongs to its self-scan; a target with
        # no ignore file of its own must not inherit those suppressions.
        grep -q 'tests/fixtures/self-assessment/\*\*' "${BATS_TEST_DIRNAME}/../../.epyon-ignore.yml" || skip "Epyon ignore rule used as the probe is gone"
        local scan_dir target_dir
        scan_dir=$(mktemp -d)
        target_dir=$(mktemp -d)

        cat > "$scan_dir/security-findings-summary.json" << 'EOF'
{
    "critical_findings": [{
        "tool": "trivy",
        "vulnerability_id": "CVE-2099-0001",
        "package_name": "somepkg",
        "package_version": "1.0.0",
        "file_path": "tests/fixtures/self-assessment/requirements.txt"
    }],
    "high_findings": [],
    "medium_findings": [],
    "low_findings": [],
    "summary": {}
}
EOF

        run env -u GITHUB_WORKSPACE SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" WARNING_ONLY=true "$SCRIPT_PATH"

        run jq -e '.critical_findings | length == 1' "$scan_dir/security-findings-filtered.json"
        [ "$status" -eq 0 ]

        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh step summary lists every tool that detected a deduplicated CVE, not just the first" {
        # generate-scan-findings-summary.sh's dedup pass keeps only .[0] as the
        # surviving finding but records ALL contributing tools in .detected_by.
        # The step-summary CVE list must render .detected_by (falling back to
        # .tool for older summaries), not just the single surviving .tool,
        # otherwise a tool whose findings fully overlap another tool's appears
        # to have found nothing even though it ran and agreed on the CVE.
        local scan_dir
        scan_dir=$(mktemp -d)
        local target_dir
        target_dir=$(mktemp -d)
        local summary_file
        summary_file=$(mktemp)

        cat > "$scan_dir/security-findings-summary.json" << 'EOF'
{
    "critical_findings": [{
        "tool": "grype-sbom",
        "detected_by": ["grype-sbom", "trivy-filesystem"],
        "vulnerability_id": "GHSA-ffc3-869f-jxw9",
        "package_name": "pyjwt",
        "package_version": "2.13.0",
        "package_path": "api/requirements-pyproject.txt"
    }],
    "high_findings": [{
        "tool": "grype-sbom",
        "detected_by": ["grype-sbom", "trivy-filesystem"],
        "vulnerability_id": "GHSA-9j54-fg26-wv3r",
        "package_name": "pyjwt",
        "package_version": "2.13.0",
        "package_path": "api/requirements-pyproject.txt"
    }],
    "medium_findings": [],
    "low_findings": [],
    "summary": {}
}
EOF

        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" GITHUB_STEP_SUMMARY="$summary_file" WARNING_ONLY=true "$SCRIPT_PATH"

        grep -q "trivy-filesystem" "$summary_file"
        grep -q "grype-sbom" "$summary_file"
        grep -q "GHSA-ffc3-869f-jxw9" "$summary_file"
        grep -q "GHSA-9j54-fg26-wv3r" "$summary_file"

        rm -rf "$scan_dir" "$target_dir"
        rm -f "$summary_file"
}

# IRIS-3376: up to 10 critical and 50 high findings pass, counted separately.
_gate_summary() {
        local dir="$1" crit="$2" high="$3" extra_tool="${4:-}"
        jq -n --argjson c "$crit" --argjson h "$high" --arg extra "$extra_tool" '
            def f($sev): {tool: "grype", vulnerability_id: ("CVE-2099-" + ($sev) + "-" + (. | tostring)),
                          package_name: ("pkg" + (. | tostring)), package_version: "1.0.0", severity: $sev};
            { critical_findings: (([range(0; $c)] | map(f("Critical")))
                + (if $extra == "" then [] else [{tool: $extra, vulnerability_id: "X", package_name: "x", package_version: "1"}] end)),
              high_findings: ([range(0; $h)] | map(f("High"))),
              medium_findings: [], low_findings: [], summary: {} }' > "$dir/security-findings-summary.json"
}

@test "check-severity-gate.sh passes with 10 critical and 50 high findings" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d); target_dir=$(mktemp -d)
        _gate_summary "$scan_dir" 10 50
        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" "$SCRIPT_PATH"
        [ "$status" -eq 0 ]
        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh fails with 11 critical findings" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d); target_dir=$(mktemp -d)
        _gate_summary "$scan_dir" 11 0
        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" "$SCRIPT_PATH"
        [ "$status" -eq 1 ]
        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh fails with 51 high findings" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d); target_dir=$(mktemp -d)
        _gate_summary "$scan_dir" 0 51
        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" "$SCRIPT_PATH"
        [ "$status" -eq 1 ]
        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh still fails on a single malware detection even under the critical allowance" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d); target_dir=$(mktemp -d)
        _gate_summary "$scan_dir" 0 0 clamav
        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" "$SCRIPT_PATH"
        [ "$status" -eq 1 ]
        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh suppresses a file-path finding by an image-name path rule" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d)
        target_dir=$(mktemp -d)

        printf '%s\n' \
            'ignores:' \
            '  - type: path' \
            '    value: "docker.io/grafana/grafana:*"' \
            '    reason: Upstream image' \
            '    approved_by: rnelson' \
            '    expires: "2099-12-31"' \
            > "$target_dir/.epyon-ignore.yml"
        cat > "$scan_dir/security-findings-summary.json" << 'EOF'
{
    "critical_findings": [{
        "tool": "grype",
        "vulnerability_id": "CVE-2026-0001",
        "package_name": "grafana",
        "package_version": "1.0",
        "file_path": "usr/share/grafana/bin/grafana",
        "target": "docker.io/grafana/grafana:11.0.0"
    }],
    "high_findings": [],
    "medium_findings": [],
    "low_findings": [],
    "summary": {}
}
EOF

        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" WARNING_ONLY=true "$SCRIPT_PATH"
        [ "$status" -eq 0 ]

        run jq -e '.critical_findings | length == 0' "$scan_dir/security-findings-filtered.json"
        [ "$status" -eq 0 ]

        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh counts Checkov findings unless a live rule suppresses them" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d); target_dir=$(mktemp -d)
        printf '%s\n' \
            'ignores:' \
            '  - type: cve' \
            '    value: CKV_GHA_7' \
            '    reason: Expired rule' \
            '    approved_by: rnelson' \
            '    expires: "2020-01-01"' \
            '  - type: cve' \
            '    value: CKV_OPENAPI_4' \
            '    reason: Live rule' \
            '    approved_by: rnelson' \
            '    expires: "2099-12-31"' \
            '  - type: path' \
            '    value: "/docs/ignored/*"' \
            '    reason: Live path rule' \
            '    approved_by: rnelson' \
            '    expires: "2099-12-31"' \
            > "$target_dir/.epyon-ignore.yml"
        cat > "$scan_dir/security-findings-summary.json" << 'EOF'
{
    "critical_findings": [],
    "high_findings": [
        {"tool": "Checkov", "id": "CKV_GHA_7", "file": ".github/workflows/sync.yml"},
        {"tool": "Checkov", "id": "CKV_K8S_15", "file": "deploy/deployment.yaml"},
        {"tool": "Checkov", "id": "CKV_OPENAPI_4", "file": "docs/api.json"},
        {"tool": "Checkov", "id": "CKV_K8S_21", "file": "docs/ignored/service.yaml"}
    ],
    "medium_findings": [],
    "low_findings": [],
    "summary": {}
}
EOF

        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" WARNING_ONLY=true "$SCRIPT_PATH"
        [ "$status" -eq 0 ]

        run jq -r '[.high_findings[].id] | join(",")' "$scan_dir/security-findings-filtered.json"
        [ "$output" = "CKV_GHA_7,CKV_K8S_15" ]
        run jq -r '.summary.total_high' "$scan_dir/security-findings-filtered.json"
        [ "$output" = "2" ]

        rm -rf "$scan_dir" "$target_dir"
}

@test "check-severity-gate.sh applies a live GHSA ignore to a Grype finding while counting a Checkov finding beside it" {
        local scan_dir target_dir
        scan_dir=$(mktemp -d); target_dir=$(mktemp -d)
        printf '%s\n' \
            'ignores:' \
            '  - type: cve' \
            '    value: GHSA-98qh-xjc8-98pq' \
            '    reason: Test fixture only' \
            '    approved_by: rnelson' \
            '    expires: "2099-01-31"' \
            > "$target_dir/.epyon-ignore.yml"
        cat > "$scan_dir/security-findings-summary.json" << 'EOF'
{
    "critical_findings": [],
    "high_findings": [
        {"tool": "grype", "vulnerability_id": "GHSA-98qh-xjc8-98pq", "package_name": "postgresql", "package_version": "42.5.5", "package_path": "tests/fixtures/sample_java/pom.xml"},
        {"tool": "Checkov", "id": "CKV_K8S_15", "file": "deploy/deployment.yaml"}
    ],
    "medium_findings": [],
    "low_findings": [],
    "summary": {}
}
EOF

        run env SCAN_DIR="$scan_dir" TARGET_DIR="$target_dir" WARNING_ONLY=true "$SCRIPT_PATH"
        [ "$status" -eq 0 ]

        run jq -r '[.high_findings[] | (.vulnerability_id // .id)] | join(",")' "$scan_dir/security-findings-filtered.json"
        [ "$output" = "CKV_K8S_15" ]

        rm -rf "$scan_dir" "$target_dir"
}
