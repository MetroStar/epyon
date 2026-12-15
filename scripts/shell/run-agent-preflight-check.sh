#!/bin/bash

# Layer 27 — Agent Preflight Policy Check
# Read-only, advisory checks to run before an AI agent does agent-assisted web testing:
# repo authorization policy, allowed targets/actions, credentials in the environment,
# committed .env files, CODEOWNERS and branch protection. Never fails or blocks a scan.
# No Docker required — pure Python.

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m'

show_help() {
    echo -e "${WHITE}Layer 27 — Agent Preflight Policy Check${NC}"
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
    echo "Output (scans/{SCAN_ID}/agent-preflight/):"
    echo "  - agent-preflight-results.json    Overall status and per-check results"
    echo "  - agent-preflight-findings.md     Human-readable report"
    echo ""
    echo "Notes:"
    echo "  - Warnings are advisory; the layer never fails the scan"
    echo "  - Opt-in: RUN_AGENT_PREFLIGHT=true (disable with SKIP_AGENT_PREFLIGHT=true)"
    echo "  - EPYON_WEBTEST_TARGET=<url> also checks that the intended target is authorised"
    exit 0
}

for arg in "$@"; do
    case $arg in
        -h|--help) show_help ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/scan-directory-template.sh"

init_scan_environment "agent-preflight"

write_skipped() {
    cat > "${OUTPUT_DIR}/agent-preflight-results.json" <<EOF
{
  "tool": "agent-preflight",
  "status": "skipped",
  "reason": "$1",
  "scan_id": "${SCAN_ID:-unknown}",
  "generated_at": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "summary": {"total_checks": 0, "passed": 0, "warnings": 0, "skipped": 0},
  "checks": []
}
EOF
}

TARGET_SCAN_DIR="${TARGET_DIR:-$(pwd)}"
TARGET_SCAN_DIR=$(realpath "${TARGET_SCAN_DIR}" 2>/dev/null) || {
    echo "[INFO] TARGET_DIR does not exist (${TARGET_DIR}) — skipping Layer 27 (agent-preflight)" >&2
    write_skipped "target directory does not exist"
    exit 0
}

if [[ -n "$SCAN_ID" ]]; then
    TARGET_NAME=$(echo "$SCAN_ID" | cut -d'_' -f1)
else
    TARGET_NAME=$(basename "$TARGET_SCAN_DIR")
fi

RESULTS_FILE="$OUTPUT_DIR/agent-preflight-results.json"
SCAN_LOG="$OUTPUT_DIR/agent-preflight.log"
SCANNER_SCRIPT="$SCRIPT_DIR/run-agent-preflight-check.py"

echo -e "${WHITE}============================================${NC}"
echo -e "${WHITE}Layer 27 — Agent Preflight${NC}"
echo -e "${WHITE}============================================${NC}"
echo "Target Directory : $TARGET_SCAN_DIR"
echo "Output Directory : $OUTPUT_DIR"
echo ""

if [[ ! -f "$SCANNER_SCRIPT" ]]; then
    echo -e "${RED}❌ Agent preflight scanner not found: $SCANNER_SCRIPT${NC}"
    record_scan_status "error" "Agent preflight scanner script not found"
    exit 1
fi

echo -e "${CYAN}🔍 Checking agent preflight policy...${NC}"
python3 "$SCANNER_SCRIPT" --target "$TARGET_SCAN_DIR" --scan-dir "$OUTPUT_DIR" --app-name "$TARGET_NAME" \
    2>&1 | tee -a "$SCAN_LOG"
SCAN_EXIT="${PIPESTATUS[0]}"

if [[ "$SCAN_EXIT" -ne 0 ]] || ! python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$RESULTS_FILE" 2>/dev/null; then
    echo -e "${RED}❌ Agent preflight scan failed${NC}"
    record_scan_status "error" "Agent preflight scan failed"
    exit 1
fi

OVERALL=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('overall', 'unknown'))" "$RESULTS_FILE" 2>/dev/null)
WARNINGS=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('summary', {}).get('warnings', 0))" "$RESULTS_FILE" 2>/dev/null)

echo -e "${GREEN}✅ Agent preflight: ${OVERALL} (${WARNINGS} warnings)${NC}"
echo "Results written to: $RESULTS_FILE"

record_scan_status "success" "Agent preflight ${OVERALL}; ${WARNINGS} warnings"
exit 0
