import { esc, act } from '../../lib/format.js';

// Globals that other modules put on window (see index.js):
/* global _registerFinding */

const LEVEL_LABELS = {
  quantum_vulnerable: ['status-open', '🚨', 'Quantum-vulnerable'],
  transitioning: ['status-warn', '⚠', 'Transitioning to PQC'],
  pqc_adopted: ['status-clean', '✓', 'PQC adopted'],
  no_crypto_detected: ['status-clean', '✓', 'No crypto detected'],
};

export function buildPqcReadinessCard(scan) {
  // Layer 22: PQC readiness. Hidden when the layer did not run for this scan.
  const pqc = scan.pqc_readiness;
  if (!pqc) return '';

  const level = pqc.readiness?.level || 'no_crypto_detected';
  const [statusClass, statusIcon, statusLabel] = LEVEL_LABELS[level] || LEVEL_LABELS.no_crypto_detected;
  const findings = pqc.findings || [];

  const rows = findings.map(f => {
    const fid = _registerFinding({
      severity:    f.severity || 'low',
      id:          f.id || '',
      tool:        'pqc-readiness',
      title:       `${f.algorithm}: ${(f.category || '').replace(/_/g, ' ')}`,
      description: `${f.description || ''} ${(f.remediation || [])[0] || ''}`.trim(),
      file:        f.file || '',
      target:      f.target || '',
    });
    return `
      <div class="hf-finding-row hf-finding-row--clickable" ${act('openFindingDetail', fid)} title="Click to view details">
        <span class="hf-finding-sev hf-sev-${esc(f.severity || 'low')}">${esc(f.severity || 'low')}</span>
        <code class="hf-finding-file">${esc(f.file || '—')}${f.line ? `:${esc(f.line)}` : ''}</code>
        <span class="hf-finding-msg">${esc(f.algorithm)} — ${esc((f.category || '').replace(/_/g, ' '))}${f.occurrences > 1 ? ` (${esc(f.occurrences)}×)` : ''}</span>
        <span class="hf-finding-chevron">›</span>
      </div>`;
  }).join('');

  const libs = pqc.pqc_adoption?.libraries || [];
  const signals = pqc.readiness?.pqc_signals || 0;
  const adoption = (libs.length || signals)
    ? `<div style="padding:8px 0;font-size:13px">PQC adoption signals: ${esc(signals)}${libs.length ? ` · libraries: ${libs.map(l => `<code>${esc(l)}</code>`).join(', ')}` : ''}</div>`
    : '';

  return `
    <details class="ms-card" id="pqc-readiness-card">
      <summary class="ms-summary">
        <span class="ms-summary-left">
          <span class="findings-chevron" aria-hidden="true"></span>
          <span class="ms-summary-title">PQC Readiness</span>
          <span class="tool-tag" style="font-size:12px">Layer 22 — Post-Quantum Cryptography</span>
        </span>
        <span class="ms-summary-right">
          <span class="hf-status-badge ${statusClass}">${statusIcon} ${statusLabel}</span>
          <span class="findings-summary-hint" style="margin-left:8px">Click to expand</span>
        </span>
      </summary>
      ${adoption}
      <div class="hf-findings" style="margin-top:10px">
        ${rows || '<div style="padding:12px;text-align:center;color:var(--text-muted);font-size:13px">✓ No quantum-vulnerable algorithms detected</div>'}
      </div>
    </details>`;
}
