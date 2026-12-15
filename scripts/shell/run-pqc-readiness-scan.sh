#!/bin/bash

# Layer 19 — Post-Quantum Cryptography (PQC) Readiness
# Inventories cryptographic algorithms in the target repository, flags quantum-vulnerable
# ones (RSA, DH, DSA, ECDH, ECDSA/EdDSA, AES-128) and detects PQC adoption signals.
# No Docker required — pure Python (optional: openssl for certificate parsing).

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m'

show_help() {
    echo -e "${WHITE}Layer 19 — Post-Quantum Cryptography Readiness${NC}"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -h, --help          Show this help message and exit"
    echo ""
    echo "Environment Variables:"
    echo "  TARGET_DIR              Directory to scan (default: current directory)"
    echo "  SCAN_ID                 Override auto-generated scan ID"
    echo "  SCAN_DIR                Override output directory for scan results"
    echo ""
    echo "Output (scans/{SCAN_ID}/pqc-readiness/):"
    echo "  - pqc-readiness-results.json    Findings, inventory, readiness level"
    echo "  - cbom.cdx.json                 CycloneDX cryptographic bill of materials"
    echo "  - pqc-readiness-findings.md     Human-readable report"
    echo ""
    echo "Notes:"
    echo "  - Findings are advisory migration items; the layer never fails the scan"
    echo "  - Disable with SKIP_PQC_READINESS=true; force on with RUN_PQC_READINESS=true"
    exit 0
}

for arg in "$@"; do
    case $arg in
        -h|--help) show_help ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/scan-directory-template.sh"

init_scan_environment "pqc-readiness"

write_skipped() {
    cat > "${OUTPUT_DIR}/pqc-readiness-results.json" <<EOF
{
  "tool": "pqc-readiness-scan",
  "status": "skipped",
  "reason": "$1",
  "scan_id": "${SCAN_ID:-unknown}",
  "generated_at": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "statistics": {"files_scanned": 0},
  "findings": []
}
EOF
}

TARGET_SCAN_DIR="${TARGET_DIR:-$(pwd)}"
TARGET_SCAN_DIR=$(realpath "${TARGET_SCAN_DIR}" 2>/dev/null) || {
    echo "[INFO] TARGET_DIR does not exist (${TARGET_DIR}) — skipping Layer 19 (pqc-readiness)" >&2
    write_skipped "target directory does not exist"
    exit 0
}

if [[ -n "$SCAN_ID" ]]; then
    TARGET_NAME=$(echo "$SCAN_ID" | cut -d'_' -f1)
else
    TARGET_NAME=$(basename "$TARGET_SCAN_DIR")
fi

RESULTS_FILE="$OUTPUT_DIR/pqc-readiness-results.json"
SCAN_LOG="$OUTPUT_DIR/pqc-readiness.log"
SCANNER_SCRIPT="$SCRIPT_DIR/run-pqc-readiness-scan.py"

echo -e "${WHITE}============================================${NC}"
echo -e "${WHITE}Layer 19 — PQC Readiness${NC}"
echo -e "${WHITE}============================================${NC}"
echo "Target Directory : $TARGET_SCAN_DIR"
echo "Output Directory : $OUTPUT_DIR"
echo ""

if [[ ! -f "$SCANNER_SCRIPT" ]]; then
    echo -e "${RED}❌ PQC readiness scanner not found: $SCANNER_SCRIPT${NC}"
    record_scan_status "error" "PQC readiness scanner script not found"
    exit 1
fi

echo -e "${CYAN}🔍 Building cryptographic inventory...${NC}"
python3 "$SCANNER_SCRIPT" --target "$TARGET_SCAN_DIR" --scan-dir "$OUTPUT_DIR" --app-name "$TARGET_NAME" \
    2>&1 | tee -a "$SCAN_LOG"
SCAN_EXIT="${PIPESTATUS[0]}"

if [[ "$SCAN_EXIT" -ne 0 ]] || ! python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$RESULTS_FILE" 2>/dev/null; then
    echo -e "${RED}❌ PQC readiness scan failed${NC}"
    record_scan_status "error" "PQC readiness scan failed"
    exit 1
fi

LEVEL=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('readiness', {}).get('level', 'unknown'))" "$RESULTS_FILE" 2>/dev/null)
TOTAL=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('summary', {}).get('total_findings', 0))" "$RESULTS_FILE" 2>/dev/null)

echo -e "${GREEN}✅ PQC readiness: ${LEVEL} (${TOTAL} findings)${NC}"
echo "Results written to: $RESULTS_FILE"

record_scan_status "success" "PQC readiness level ${LEVEL}; ${TOTAL} findings"
exit 0
