#!/usr/bin/env bats
# Tests for Layer 22 — PQC Readiness (run-pqc-readiness-scan.sh / .py)

SCRIPT_DIR="${BATS_TEST_DIRNAME}/../../scripts/shell"
BASH_SCRIPT="$SCRIPT_DIR/run-pqc-readiness-scan.sh"
PY_SCRIPT="$SCRIPT_DIR/run-pqc-readiness-scan.py"
FIXTURES="${BATS_TEST_DIRNAME}/../fixtures/pqc-readiness"

setup() {
    export TEST_OUTPUT_DIR="$(mktemp -d)"
}

teardown() {
    [[ -d "$TEST_OUTPUT_DIR" ]] && rm -rf "$TEST_OUTPUT_DIR"
}

query() {
    python3 -c "import json; d=json.load(open('$TEST_OUTPUT_DIR/pqc-readiness-results.json')); $1"
}

@test "PQC readiness: --help works and syntax is valid" {
    run "$BASH_SCRIPT" --help
    [ "$status" -eq 0 ]
    [[ "$output" =~ "Layer 22" ]]
    run bash -n "$BASH_SCRIPT"
    [ "$status" -eq 0 ]
}

@test "PQC readiness: flags RSA and ECDSA in vulnerable fixture" {
    run python3 "$PY_SCRIPT" --target "$FIXTURES/vulnerable" --scan-dir "$TEST_OUTPUT_DIR" --app-name t
    [ "$status" -eq 0 ]
    run query "print(sorted({f['rule_id'] for f in d['findings']}))"
    [[ "$output" =~ "rsa-keygen" ]]
    [[ "$output" =~ "ecdsa-signature" ]]
    [[ "$output" =~ "rsa-key-exchange" ]]
    run query "print(d['readiness']['level'])"
    [ "$output" = "quantum_vulnerable" ]
}

@test "PQC readiness: key establishment rates Medium, signatures rate Low" {
    python3 "$PY_SCRIPT" --target "$FIXTURES/vulnerable" --scan-dir "$TEST_OUTPUT_DIR" --app-name t
    run query "print({f['rule_id']: f['severity'] for f in d['findings']})"
    [[ "$output" =~ "'rsa-key-exchange': 'Medium'" ]]
    [[ "$output" =~ "'ecdsa-signature': 'Low'" ]]
}

@test "PQC readiness: hybrid ML-KEM line is an adoption signal, not a finding" {
    python3 "$PY_SCRIPT" --target "$FIXTURES/pqc" --scan-dir "$TEST_OUTPUT_DIR" --app-name t
    run query "print(d['summary']['total_findings'], d['readiness']['hybrid_signals'], d['readiness']['level'])"
    [ "$output" = "0 1 pqc_adopted" ]
    run query "print(d['pqc_adoption']['libraries'])"
    [[ "$output" =~ "liboqs" ]]
}

@test "PQC readiness: inventories classical crypto libraries" {
    python3 "$PY_SCRIPT" --target "$FIXTURES/vulnerable" --scan-dir "$TEST_OUTPUT_DIR" --app-name t
    run query "print(d['inventory']['libraries']['classical'])"
    [[ "$output" =~ "cryptography" ]]
}

@test "PQC readiness: writes CBOM and markdown report" {
    python3 "$PY_SCRIPT" --target "$FIXTURES/vulnerable" --scan-dir "$TEST_OUTPUT_DIR" --app-name t
    [ -f "$TEST_OUTPUT_DIR/pqc-readiness-findings.md" ]
    run python3 -c "import json; d=json.load(open('$TEST_OUTPUT_DIR/cbom.cdx.json')); print(d['bomFormat'], d['components'][0]['type'])"
    [ "$output" = "CycloneDX cryptographic-asset" ]
}

@test "PQC readiness: skips test directories" {
    mkdir -p "$TEST_OUTPUT_DIR/repo/tests"
    cp "$FIXTURES/vulnerable/crypto.py" "$TEST_OUTPUT_DIR/repo/tests/crypto.py"
    python3 "$PY_SCRIPT" --target "$TEST_OUTPUT_DIR/repo" --scan-dir "$TEST_OUTPUT_DIR/out" --app-name t
    run python3 -c "import json; print(json.load(open('$TEST_OUTPUT_DIR/out/pqc-readiness-results.json'))['summary']['total_findings'])"
    [ "$output" = "0" ]
}

@test "PQC readiness: wrapper writes results under SCAN_DIR/pqc-readiness and never fails on findings" {
    run env TARGET_DIR="$FIXTURES/vulnerable" SCAN_DIR="$TEST_OUTPUT_DIR" "$BASH_SCRIPT"
    [ "$status" -eq 0 ]
    [ -f "$TEST_OUTPUT_DIR/pqc-readiness/pqc-readiness-results.json" ]
}

@test "PQC readiness: parser exposes pqc_readiness block" {
    python3 "$PY_SCRIPT" --target "$FIXTURES/vulnerable" --scan-dir "$TEST_OUTPUT_DIR/pqc-readiness" --app-name t
    cd "${BATS_TEST_DIRNAME}/../../web"
    run python3 -c "
from pathlib import Path
from api.parsers import parse_pqc_readiness_dir
r = parse_pqc_readiness_dir(Path('$TEST_OUTPUT_DIR'))
print(r['readiness']['level'], len(r['findings']) > 0, r['findings'][0]['tool'])"
    [ "$status" -eq 0 ]
    [[ "$output" =~ "quantum_vulnerable True pqc-readiness" ]]
}
