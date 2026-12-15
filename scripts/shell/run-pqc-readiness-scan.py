#!/usr/bin/env python3
"""
Layer 22 — Post-Quantum Cryptography (PQC) Readiness

Builds a cryptographic inventory of a target repository and flags algorithms that a
cryptographically relevant quantum computer would break (Shor: RSA, DH, DSA, ECDH,
ECDSA/EdDSA) or weaken (Grover: AES-128), plus legacy primitives that are already weak.
It also records PQC adoption signals (ML-KEM / ML-DSA / SLH-DSA, hybrid TLS groups,
liboqs and similar libraries).

Findings are advisory migration items, not CVEs. Key-establishment findings (exposed to
harvest-now-decrypt-later) rate Medium; signature findings rate Low.

Scans:
- Source files and config files (regex rules, one finding per rule per file)
- PEM keys and certificates (key type, size and signature algorithm via `openssl` when available)
- Dependency manifests (classical crypto libraries and PQC libraries)

Outputs (in --scan-dir):
- pqc-readiness-results.json   Findings, inventory, adoption signals, readiness level
- cbom.cdx.json                Best-effort CycloneDX 1.6 cryptographic bill of materials
- pqc-readiness-findings.md    Human-readable report

Usage:
    python3 run-pqc-readiness-scan.py --target /path/to/repo --scan-dir /path/to/output --app-name myapp
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from epyon_test_paths import is_test_path
except ImportError:  # pragma: no cover - module ships alongside this script
    def is_test_path(path: str, root: Optional[str] = None) -> bool:
        return False

SKIP_DIRS = {
    '.git', 'node_modules', 'venv', '.venv', 'env', 'vendor', 'dist', 'build',
    '__pycache__', 'site-packages', '.tox', '.mypy_cache', 'target', '.next',
}
SOURCE_EXTS = {
    '.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.java', '.kt', '.go', '.rs',
    '.c', '.h', '.cc', '.cpp', '.hpp', '.cs', '.rb', '.php', '.swift', '.sh', '.scala',
}
CONFIG_EXTS = {
    '.conf', '.cnf', '.cfg', '.ini', '.yml', '.yaml', '.json', '.toml', '.properties',
    '.xml', '.tf', '.env.example', '.service',
}
KEY_EXTS = {'.pem', '.crt', '.cer', '.key', '.pub'}
CONFIG_NAMES = {'sshd_config', 'ssh_config', 'nginx.conf', 'httpd.conf', 'Dockerfile'}
MANIFEST_NAMES = {
    'package.json', 'go.mod', 'pom.xml', 'build.gradle', 'build.gradle.kts',
    'Cargo.toml', 'Gemfile', 'pyproject.toml', 'Pipfile',
}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20000

SHOR = 'Shor: broken by a cryptographically relevant quantum computer'
GROVER = 'Grover: effective security halved'
CLASSICAL = 'Already weak against classical attacks'
KEM_FIX = 'ML-KEM (FIPS 203); use a hybrid (e.g. X25519MLKEM768) during transition'
SIG_FIX = 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); LMS/XMSS for firmware signing'

# (rule id, algorithm, category, severity, confidence, primitive, threat, replacement, regex)
RULES = [
    ('rsa-keygen', 'RSA', 'key_establishment_or_signature', 'Medium', 'high', 'pke', SHOR, f'{KEM_FIX}; {SIG_FIX}',
     r'rsa\.generate_private_key|RSA\.(generate|construct|generate_key)\b|generateKeyPairSync\(\s*[\'"]rsa|'
     r'rsa\.GenerateKey|KeyPairGenerator\.getInstance\(\s*"RSA"|OpenSSL::PKey::RSA\.(new|generate)|'
     r'RSA_generate_key|RSACryptoServiceProvider|RSA\.Create\('),
    ('rsa-key-exchange', 'RSA', 'key_establishment', 'Medium', 'medium', 'pke', SHOR, KEM_FIX,
     r'\bssh-rsa\b|TLS_RSA_WITH|ECDHE-RSA|DHE-RSA|\bRSA-OAEP\b|RSA/ECB|\bRSAES\b'),
    ('rsa-signature', 'RSA', 'signature', 'Low', 'medium', 'signature', SHOR, SIG_FIX,
     r'\b(RS|PS)(256|384|512)\b|\brsa-sha(1|256|512)\b|SHA(256|384|512)withRSA'),
    ('rsa-weak-key-size', 'RSA', 'weak_key_size', 'High', 'medium', 'pke', CLASSICAL, 'RSA >= 3072 bits today; migrate to ML-KEM / ML-DSA',
     r'rsa[:_\- ]?(512|768|1024)\b|RSA.{0,40}\b(512|1024)\b'),
    ('ecdh-key-exchange', 'ECDH', 'key_establishment', 'Medium', 'medium', 'key-agree', SHOR, KEM_FIX,
     r'\bECDHE?\b|\becdh\b|\bX25519\b|\bx25519\b|\bcurve25519\b|createECDH|\bX448\b'),
    ('ecdsa-signature', 'ECDSA/EdDSA', 'signature', 'Low', 'medium', 'signature', SHOR, SIG_FIX,
     r'\bECDSA\b|\becdsa\b|\bES(256|384|512)\b|\bEd25519\b|\bed25519\b|\bEdDSA\b|\bsecp(256|384|521)r1\b|\bprime256v1\b|ec\.generate_private_key'),
    ('dh-key-exchange', 'DH', 'key_establishment', 'Medium', 'medium', 'key-agree', SHOR, KEM_FIX,
     r'DiffieHellman|diffie-hellman|\bDHE?\b|dhparam|ssl_dhparam|DH_generate|KeyAgreement\.getInstance\(\s*"DH"'),
    ('dsa-signature', 'DSA', 'signature', 'Medium', 'medium', 'signature', f'{SHOR}; also deprecated', SIG_FIX,
     r'\bDSA\b|dsa\.generate_private_key|\bssh-dss\b'),
    ('legacy-cipher', '3DES/RC4/DES', 'classical_weak', 'Medium', 'medium', 'block-cipher', CLASSICAL, 'AES-256-GCM or ChaCha20-Poly1305',
     r'\b(3DES|TripleDES|DESede|RC4|ARCFOUR)\b'),
    ('legacy-hash', 'MD5/SHA-1', 'classical_weak', 'Low', 'medium', 'hash', CLASSICAL, 'SHA-384/SHA-512 or SHA-3',
     r'hashlib\.(md5|sha1)\(|createHash\(\s*[\'"](md5|sha1)[\'"]|MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"|\bSHA-?1withRSA\b'),
    ('aes-128', 'AES-128', 'symmetric_strength', 'Low', 'low', 'block-cipher', GROVER, 'AES-256 (CNSA 2.0)',
     r'\bAES[-_]?128\b|\baes-128-'),
]
COMPILED_RULES = [(r[:8], re.compile(r[8])) for r in RULES]

PQC_SIGNAL = re.compile(
    r'ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|\bmlkem|\bmldsa|\bslhdsa|\bkyber\d*|dilithium|sphincs|'
    r'falcon-?(512|1024)|liboqs|\boqs\b|pqcrypto|FIPS ?20[345]\b|X25519MLKEM768|X25519Kyber768|'
    r'SecP256r1MLKEM768|sntrup761|\bXMSS\b', re.IGNORECASE)
HYBRID_SIGNAL = re.compile(r'X25519MLKEM768|X25519Kyber768|SecP256r1MLKEM768|sntrup761x25519|hybrid', re.IGNORECASE)

CLASSICAL_LIBS = (
    'cryptography', 'pycryptodome', 'pycryptodomex', 'pyopenssl', 'paramiko', 'jsonwebtoken',
    'node-forge', 'jose', 'bcrypt', 'bouncycastle', 'bcprov', 'openssl', 'crypto-js', 'golang.org/x/crypto',
)
PQC_LIBS = (
    'liboqs', 'oqs', 'pqcrypto', 'kyber-py', 'dilithium-py', 'cloudflare/circl', 'bcpqc',
    '@noble/post-quantum', 'crystals-kyber', 'pqc', 'mlkem', 'oqs-provider',
)

PRIMITIVE_BY_ALGO = {r[1]: r[5] for r in RULES}


class PQCReadinessScanner:
    def __init__(self, target_dir: Path, scan_dir: Path, app_name: str):
        self.target_dir = target_dir
        self.scan_dir = scan_dir
        self.app_name = app_name
        self.findings: List[Dict] = []
        self.signals: List[Dict] = []
        self.libraries: Dict[str, set] = {'classical': set(), 'pqc': set()}
        self.stats = {'files_scanned': 0, 'files_with_crypto': 0, 'certificates_parsed': 0,
                      'openssl_available': shutil.which('openssl') is not None}

    def scan(self) -> Dict:
        for path in self._iter_files():
            self.stats['files_scanned'] += 1
            rel = path.relative_to(self.target_dir).as_posix()
            if path.name in MANIFEST_NAMES or (path.name.startswith('requirements') and path.suffix == '.txt'):
                self._scan_manifest(path, rel)
            suffix = path.suffix.lower()
            if suffix in KEY_EXTS:
                self._scan_key_file(path, rel)
            if suffix in SOURCE_EXTS or suffix in CONFIG_EXTS or path.name in CONFIG_NAMES or suffix in KEY_EXTS:
                self._scan_text(path, rel)
        return self._report()

    def _iter_files(self):
        count = 0
        stack = [self.target_dir]
        while stack:
            current = stack.pop()
            try:
                entries = sorted(current.iterdir())
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    if entry.name not in SKIP_DIRS:
                        stack.append(entry)
                    continue
                rel = entry.relative_to(self.target_dir).as_posix()
                if is_test_path(rel):
                    continue
                try:
                    if entry.stat().st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                count += 1
                if count > MAX_FILES:
                    return
                yield entry

    @staticmethod
    def _read(path: Path) -> Optional[str]:
        try:
            return path.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            return None

    def _scan_text(self, path: Path, rel: str) -> None:
        text = self._read(path)
        if text is None:
            return
        hits: Dict[str, Dict] = {}
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                continue
            if PQC_SIGNAL.search(line):
                kind = 'hybrid' if HYBRID_SIGNAL.search(line) else 'pqc'
                if len(self.signals) < 200:
                    self.signals.append({'file': rel, 'line': lineno, 'kind': kind, 'evidence': line.strip()[:160]})
                continue
            for meta, rx in COMPILED_RULES:
                if rx.search(line):
                    hit = hits.setdefault(meta[0], {'meta': meta, 'line': lineno, 'count': 0, 'evidence': line.strip()[:160]})
                    hit['count'] += 1
        if hits:
            self.stats['files_with_crypto'] += 1
        for hit in hits.values():
            self._add_finding(hit['meta'], rel, hit['line'], hit['evidence'], hit['count'])

    def _add_finding(self, meta, rel: str, line: int, evidence: str, count: int, confidence: Optional[str] = None) -> None:
        rule_id, algo, category, severity, rule_conf, _prim, threat, fix = meta
        self.findings.append({
            'rule_id': rule_id,
            'type': 'crypto_quantum_risk' if category != 'classical_weak' else 'crypto_weak_algorithm',
            'algorithm': algo,
            'category': category,
            'severity': severity,
            'confidence': confidence or rule_conf,
            'file': rel,
            'line': line,
            'occurrences': count,
            'evidence': evidence,
            'description': f'{algo} usage ({category.replace("_", " ")}). {threat}.',
            'remediation': [f'Replace or hybridize with: {fix}', 'Prefer crypto-agile abstractions so algorithms can be swapped by configuration.'],
        })

    def _scan_key_file(self, path: Path, rel: str) -> None:
        text = self._read(path)
        if not text:
            return
        key_headers = {
            'BEGIN RSA PRIVATE KEY': ('RSA', 'rsa-keygen'),
            'BEGIN EC PRIVATE KEY': ('ECDSA/EdDSA', 'ecdsa-signature'),
            'BEGIN DSA PRIVATE KEY': ('DSA', 'dsa-signature'),
        }
        for header, (algo, rule_id) in key_headers.items():
            if header in text:
                meta = next(r for r, _ in COMPILED_RULES if r[0] == rule_id)
                line = next((i for i, ln in enumerate(text.splitlines(), 1) if header in ln), 1)
                self._add_finding(meta, rel, line, f'-----{header}-----', 1, confidence='high')
        if 'BEGIN CERTIFICATE' in text and self.stats['openssl_available']:
            self._scan_certificate(path, rel)

    def _scan_certificate(self, path: Path, rel: str) -> None:
        try:
            out = subprocess.run(['openssl', 'x509', '-noout', '-text', '-in', str(path)],
                                 capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            return
        if not out:
            return
        self.stats['certificates_parsed'] += 1
        key_algo = re.search(r'Public Key Algorithm:\s*(\S+)', out)
        key_bits = re.search(r'Public-Key:\s*\((\d+) bit\)', out)
        sig_algo = re.search(r'Signature Algorithm:\s*(\S+)', out)
        algo_name = (key_algo.group(1) if key_algo else '').lower()
        bits = int(key_bits.group(1)) if key_bits else 0
        if 'rsa' in algo_name:
            rule_id = 'rsa-weak-key-size' if bits and bits < 2048 else 'rsa-signature'
        elif 'ec' in algo_name or 'ed25519' in algo_name:
            rule_id = 'ecdsa-signature'
        else:
            return
        meta = next(r for r, _ in COMPILED_RULES if r[0] == rule_id)
        evidence = f'X.509 key={key_algo.group(1) if key_algo else "?"} {bits or "?"} bit, signature={sig_algo.group(1) if sig_algo else "?"}'
        self._add_finding(meta, rel, 1, evidence, 1, confidence='high')

    def _scan_manifest(self, path: Path, rel: str) -> None:
        text = (self._read(path) or '').lower()
        for lib in CLASSICAL_LIBS:
            if re.search(rf'(^|["\'\s/:>=<~@]){re.escape(lib)}($|["\'\s=<>~@,:/])', text, re.MULTILINE):
                self.libraries['classical'].add(lib)
        for lib in PQC_LIBS:
            if re.search(rf'(^|["\'\s/:>=<~@]){re.escape(lib)}($|["\'\s=<>~@,:/-])', text, re.MULTILINE):
                self.libraries['pqc'].add(lib)

    def _readiness(self) -> Dict:
        pqc = [s for s in self.signals if s['kind'] in ('pqc', 'hybrid')]
        has_pqc = bool(pqc) or bool(self.libraries['pqc'])
        quantum_vuln = [f for f in self.findings if f['category'] in ('key_establishment', 'key_establishment_or_signature', 'signature')]
        if not self.findings and not has_pqc:
            level = 'no_crypto_detected'
        elif has_pqc and not quantum_vuln:
            level = 'pqc_adopted'
        elif has_pqc:
            level = 'transitioning'
        else:
            level = 'quantum_vulnerable'
        return {
            'level': level,
            'quantum_vulnerable_findings': len(quantum_vuln),
            'pqc_signals': len(pqc),
            'hybrid_signals': len([s for s in pqc if s['kind'] == 'hybrid']),
        }

    def _inventory(self) -> Dict:
        algos: Dict[str, Dict] = {}
        for f in self.findings:
            entry = algos.setdefault(f['algorithm'], {'occurrences': 0, 'files': []})
            entry['occurrences'] += f['occurrences']
            if f['file'] not in entry['files']:
                entry['files'].append(f['file'])
        return {
            'algorithms': algos,
            'libraries': {k: sorted(v) for k, v in self.libraries.items()},
        }

    def _report(self) -> Dict:
        sev = lambda s: len([f for f in self.findings if f['severity'] == s])  # noqa: E731
        return {
            'tool': 'pqc-readiness-scan',
            'version': '1.0',
            'status': 'completed',
            'target': str(self.target_dir),
            'app_name': self.app_name,
            'generated_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'statistics': self.stats,
            'readiness': self._readiness(),
            'inventory': self._inventory(),
            'pqc_adoption': {'signals': self.signals[:50], 'libraries': sorted(self.libraries['pqc'])},
            'findings': self.findings,
            'summary': {
                'total_findings': len(self.findings),
                'critical_findings': sev('Critical'),
                'high_findings': sev('High'),
                'medium_findings': sev('Medium'),
                'low_findings': sev('Low'),
            },
        }


def build_cbom(report: Dict) -> Dict:
    components = []
    for algo, info in report['inventory']['algorithms'].items():
        components.append({
            'type': 'cryptographic-asset',
            'bom-ref': f'crypto/algorithm/{algo.lower().replace("/", "-")}',
            'name': algo,
            'cryptoProperties': {
                'assetType': 'algorithm',
                'algorithmProperties': {'primitive': PRIMITIVE_BY_ALGO.get(algo, 'other')},
            },
            'evidence': {'occurrences': [{'location': f} for f in info['files'][:50]]},
        })
    return {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'version': 1,
        'metadata': {
            'timestamp': report['generated_at'],
            'tools': {'components': [{'type': 'application', 'name': 'epyon-pqc-readiness-scan', 'version': report['version']}]},
            'component': {'type': 'application', 'name': report['app_name']},
        },
        'components': components,
    }


def build_markdown(report: Dict) -> str:
    r = report['readiness']
    lines = [
        f"# PQC Readiness — {report['app_name']}", '',
        f"- Readiness level: **{r['level']}**",
        f"- Quantum-vulnerable findings: {r['quantum_vulnerable_findings']}",
        f"- PQC adoption signals: {r['pqc_signals']} (hybrid: {r['hybrid_signals']})",
        f"- Files scanned: {report['statistics']['files_scanned']}", '',
        'Findings are migration items, not CVEs. Key-establishment algorithms are exposed to '
        'harvest-now-decrypt-later and should be prioritized over signatures.', '',
    ]
    for sev in ('Critical', 'High', 'Medium', 'Low'):
        group = [f for f in report['findings'] if f['severity'] == sev]
        if not group:
            continue
        lines += [f'## {sev} ({len(group)})', '']
        for f in group:
            lines.append(f"- **{f['algorithm']}** `{f['file']}:{f['line']}` ({f['occurrences']}x, {f['confidence']} confidence) — {f['category'].replace('_', ' ')}")
            lines.append(f"  - {f['remediation'][0]}")
        lines.append('')
    if report['pqc_adoption']['libraries'] or report['pqc_adoption']['signals']:
        lines += ['## PQC adoption signals', '']
        lines += [f"- Library: `{lib}`" for lib in report['pqc_adoption']['libraries']]
        lines += [f"- `{s['file']}:{s['line']}` ({s['kind']})" for s in report['pqc_adoption']['signals'][:20]]
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description='Layer 22 — Post-Quantum Cryptography Readiness')
    parser.add_argument('--target', required=True, help='Target directory to scan')
    parser.add_argument('--scan-dir', required=True, help='Output directory for results')
    parser.add_argument('--app-name', required=True, help='Application name')
    args = parser.parse_args()

    target_dir = Path(args.target).resolve()
    scan_dir = Path(args.scan_dir).resolve()
    if not target_dir.is_dir():
        print(f'[ERROR] Target directory does not exist: {target_dir}', file=sys.stderr)
        sys.exit(1)
    scan_dir.mkdir(parents=True, exist_ok=True)

    report = PQCReadinessScanner(target_dir, scan_dir, args.app_name).scan()

    (scan_dir / 'pqc-readiness-results.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    (scan_dir / 'cbom.cdx.json').write_text(json.dumps(build_cbom(report), indent=2), encoding='utf-8')
    (scan_dir / 'pqc-readiness-findings.md').write_text(build_markdown(report), encoding='utf-8')

    print(f"[INFO] Files scanned: {report['statistics']['files_scanned']}")
    print(f"[INFO] Readiness level: {report['readiness']['level']}")
    print(f"[INFO] Findings: {report['summary']['total_findings']} "
          f"(high {report['summary']['high_findings']}, medium {report['summary']['medium_findings']}, "
          f"low {report['summary']['low_findings']})")
    print(f"[INFO] PQC adoption signals: {report['readiness']['pqc_signals']}")


if __name__ == '__main__':
    main()
