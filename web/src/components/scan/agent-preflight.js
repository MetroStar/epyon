import { esc } from '../../lib/format.js';

const STATUS_ICON = { pass: '✓', warn: '⚠', skipped: '–' };
const STATUS_CLASS = { pass: 'hf-sev-low', warn: 'hf-sev-medium', skipped: 'hf-sev-low' };

export function buildAgentPreflightCard(scan) {
  // Layer 27: advisory agent preflight. Hidden when the layer did not run for this scan.
  const pf = scan.agent_preflight;
  if (!pf) return '';

  const checks = pf.checks || [];
  const warnings = pf.summary?.warnings || 0;
  const [statusClass, statusIcon, statusLabel] = warnings
    ? ['status-warn', '⚠', `${warnings} warning${warnings > 1 ? 's' : ''}`]
    : ['status-clean', '✓', 'Preflight passed'];

  const rows = checks.map(c => `
    <div class="hf-finding-row" title="${esc(c.remediation || '')}">
      <span class="hf-finding-sev ${STATUS_CLASS[c.status] || ''}">${STATUS_ICON[c.status] || ''} ${esc(c.status)}</span>
      <span class="hf-finding-file">${esc(c.title)}</span>
      <span class="hf-finding-msg">${esc(c.detail)}${c.status === 'warn' && c.remediation ? ` — <em>${esc(c.remediation)}</em>` : ''}</span>
    </div>`).join('');

  const meta = `<div style="padding:8px 0;font-size:13px;color:var(--text-muted)">Advisory only — never blocks a scan.
    Policy: ${pf.policy_file ? `<code>${esc(pf.policy_file)}</code>` : 'none found'}${pf.web_target ? ` · target: <code>${esc(pf.web_target)}</code>` : ''}</div>`;

  return `
    <details class="ms-card" id="agent-preflight-card">
      <summary class="ms-summary">
        <span class="ms-summary-left">
          <span class="findings-chevron" aria-hidden="true"></span>
          <span class="ms-summary-title">Agent Preflight</span>
          <span class="tool-tag" style="font-size:12px">Layer 27 — Policy checks before agent-assisted testing</span>
        </span>
        <span class="ms-summary-right">
          <span class="hf-status-badge ${statusClass}">${statusIcon} ${esc(statusLabel)}</span>
          <span class="findings-summary-hint" style="margin-left:8px">Click to expand</span>
        </span>
      </summary>
      ${meta}
      <div class="hf-findings" style="margin-top:10px">${rows}</div>
    </details>`;
}
