#!/usr/bin/env python3
"""
Layer 27 — Agent Preflight Policy Check

Read-only checks to run before an AI agent (or any tool doing active, agent-assisted web
testing) is given access to a repository or a running target. It verifies that the repo
declares an authorization policy and that the environment is safe to hand to an agent.

The layer is advisory: every check is `pass`, `warn` or `skipped`. A warning never fails
the scan and never blocks anything; it is a finding for a human to act on.

Policy file (in the scanned repo, first match wins):
    .epyon-preflight.yml | .epyon-preflight.yaml | .epyon-preflight.json

    owner: security-team@example.com
    expires: 2027-01-31
    environment: staging
    allowed_targets: [staging.example.com, 10.20.0.0/24]
    allowed_actions: [read-only, active-testing]
    max_requests_per_second: 5
    test_window: "Mon-Fri 22:00-06:00 UTC"

Checks:
- policy_present, policy_owner, policy_expiry, policy_environment
- allowed_targets (declared, no wildcards, nothing production-looking)
- target_authorized (only when --web-target / EPYON_WEBTEST_TARGET is given)
- allowed_actions, rate_limit, test_window
- env_secrets (credential variable NAMES set in the environment; values are never read out)
- env_files (committed .env files)
- codeowners
- branch_protection (only when GITHUB_TOKEN and GITHUB_REPOSITORY are set)

Outputs (in --scan-dir):
- agent-preflight-results.json   Overall status and per-check results
- agent-preflight-findings.md    Human-readable report

Usage:
    python3 run-agent-preflight-check.py --target /path/to/repo --scan-dir /path/to/output --app-name myapp \
        [--web-target https://staging.example.com]
"""

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

POLICY_NAMES = ('.epyon-preflight.yml', '.epyon-preflight.yaml', '.epyon-preflight.json')
VALID_ACTIONS = {'read-only', 'active-testing', 'write', 'destructive'}
RISKY_ACTIONS = {'write', 'destructive'}
CREDENTIAL_ENV_VARS = (
    'JIRA_API_TOKEN', 'GITHUB_TOKEN', 'GH_PAT', 'OPENAI_API_KEY', 'NVD_API_KEY',
    'DOCKERHUB_TOKEN', 'ANTHROPIC_API_KEY', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
)
PROD_HINT = re.compile(r'(^|[.\-_])(prod|production|live)([.\-_]|$)', re.IGNORECASE)


# ── Policy parsing (stdlib only: JSON, PyYAML if present, else a small YAML subset) ──

def _scalar(value: str) -> Any:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'':
        return v[1:-1]
    if v.lower() in ('true', 'false'):
        return v.lower() == 'true'
    if re.fullmatch(r'-?\d+(\.\d+)?', v):
        return float(v) if '.' in v else int(v)
    return v


def _strip_comment(line: str) -> str:
    out, quote = [], ''
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ''
        elif ch in '"\'':
            quote = ch
        elif ch == '#' and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
    return ''.join(out).rstrip()


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Top-level `key: value`, `key: [a, b]` and `key:` + `- item` lists. Nothing else."""
    data: Dict[str, Any] = {}
    current: Optional[str] = None
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        item = re.match(r'^\s+-\s+(.*)$', line)
        if item and current is not None:
            data.setdefault(current, [])
            if isinstance(data[current], list):
                data[current].append(_scalar(item.group(1)))
            continue
        m = re.match(r'^([A-Za-z_][\w-]*)\s*:\s*(.*)$', line)
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        if val == '':
            current = key
            data[key] = []
        elif val.startswith('[') and val.endswith(']'):
            data[key] = [_scalar(p) for p in val[1:-1].split(',') if p.strip()]
            current = None
        else:
            data[key] = _scalar(val)
            current = None
    return data


def load_policy(target: Path) -> tuple[Optional[Path], Optional[Dict[str, Any]], Optional[str]]:
    for name in POLICY_NAMES:
        path = target / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding='utf-8')
            if name.endswith('.json'):
                data = json.loads(text)
            else:
                try:
                    import yaml  # type: ignore
                    data = yaml.safe_load(text)
                except ImportError:
                    data = parse_simple_yaml(text)
            if not isinstance(data, dict):
                return path, None, 'policy file must contain a mapping at the top level'
            return path, data, None
        except Exception as e:  # malformed policy is a warning, never a crash
            return path, None, f'could not parse policy file: {e}'
    return None, None, None


# ── Helpers ──────────────────────────────────────────────────────────────────

def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _parse_date(value: Any) -> Optional[date]:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError:
        return None


def _host_of(target: str) -> str:
    parsed = urlparse(target if '://' in target else f'//{target}')
    return (parsed.hostname or '').lower()


def _unsafe_address(host: str) -> Optional[str]:
    """Reason a literal IP / well-known name must never be tested without an allowlist entry."""
    if host in ('localhost', 'metadata.google.internal') or host.endswith('.localhost') or host.endswith('.internal'):
        return 'loopback or internal hostname'
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if ip.is_loopback:
        return 'loopback address'
    if ip.is_link_local:
        return 'link-local address (cloud metadata range)'
    if ip.is_private:
        return 'private address'
    if ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return 'reserved address'
    return None


def _allowlisted(host: str, allowed: List[str]) -> bool:
    for entry in allowed:
        entry_host = _host_of(entry) if '/' not in entry or '://' in entry else entry
        try:
            net = ipaddress.ip_network(entry_host, strict=False)
            try:
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                pass
            continue
        except ValueError:
            pass
        if fnmatch.fnmatch(host, entry_host.lower()):
            return True
    return False


class Preflight:
    def __init__(self, target: Path, scan_dir: Path, app_name: str, web_target: str):
        self.target = target
        self.scan_dir = scan_dir
        self.app_name = app_name
        self.web_target = web_target
        self.checks: List[Dict[str, Any]] = []

    def add(self, check_id: str, title: str, status: str, detail: str, remediation: str = '') -> None:
        self.checks.append({
            'id': check_id, 'title': title, 'status': status,
            'detail': detail, 'remediation': remediation,
        })

    def run(self) -> Dict[str, Any]:
        path, policy, error = load_policy(self.target)
        self._policy_checks(path, policy, error)
        self._environment_checks()
        self._repo_checks()

        warned = [c for c in self.checks if c['status'] == 'warn']
        passed = [c for c in self.checks if c['status'] == 'pass']
        skipped = [c for c in self.checks if c['status'] == 'skipped']
        return {
            'tool': 'agent-preflight',
            'status': 'completed',
            'app_name': self.app_name,
            'generated_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'mode': 'advisory',
            'overall': 'warn' if warned else 'pass',
            'web_target': self.web_target or None,
            'policy_file': path.name if path else None,
            'policy': self._public_policy(policy),
            'summary': {
                'total_checks': len(self.checks),
                'passed': len(passed), 'warnings': len(warned), 'skipped': len(skipped),
            },
            'checks': self.checks,
        }

    @staticmethod
    def _public_policy(policy: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not policy:
            return {}
        keys = ('owner', 'expires', 'environment', 'allowed_targets', 'allowed_actions',
                'max_requests_per_second', 'test_window')
        return {k: policy[k] for k in keys if k in policy}

    # ── Policy ───────────────────────────────────────────────────────────────
    def _policy_checks(self, path: Optional[Path], policy: Optional[Dict[str, Any]], error: Optional[str]) -> None:
        fix = f'Add a {POLICY_NAMES[0]} to the repository root (see docs/scanning/AGENT_PREFLIGHT.md).'
        if error:
            self.add('policy_present', 'Authorization policy file', 'warn',
                     f'{path.name}: {error}', 'Fix the policy file so it parses as a mapping.')
            return
        if not policy:
            self.add('policy_present', 'Authorization policy file', 'warn',
                     'No agent preflight policy found in the repository.', fix)
            return
        self.add('policy_present', 'Authorization policy file', 'pass', f'Found {path.name}.')

        owner = str(policy.get('owner') or '').strip()
        self.add('policy_owner', 'Policy owner', 'pass' if owner else 'warn',
                 f'Owner: {owner}' if owner else 'No `owner` declared for who authorised agent testing.',
                 '' if owner else 'Set `owner:` to the accountable person or team.')

        expires = policy.get('expires')
        if expires in (None, ''):
            self.add('policy_expiry', 'Authorization not expired', 'warn',
                     'No `expires` date; authorization never lapses.', 'Set `expires:` (YYYY-MM-DD).')
        else:
            parsed = _parse_date(expires)
            if parsed is None:
                self.add('policy_expiry', 'Authorization not expired', 'warn',
                         f'`expires` is not a valid date: {expires}', 'Use YYYY-MM-DD.')
            elif parsed < date.today():
                self.add('policy_expiry', 'Authorization not expired', 'warn',
                         f'Authorization expired on {parsed.isoformat()}.', 'Renew the authorization and update `expires:`.')
            else:
                self.add('policy_expiry', 'Authorization not expired', 'pass', f'Valid until {parsed.isoformat()}.')

        env = str(policy.get('environment') or '').strip()
        if not env:
            self.add('policy_environment', 'Target environment declared', 'warn',
                     'No `environment` declared.', 'Set `environment:` (e.g. staging, dev).')
        elif PROD_HINT.search(env):
            self.add('policy_environment', 'Target environment declared', 'warn',
                     f'Environment is `{env}`; active agent testing against production needs explicit review.',
                     'Point the policy at a non-production environment.')
        else:
            self.add('policy_environment', 'Target environment declared', 'pass', f'Environment: {env}.')

        targets = _as_list(policy.get('allowed_targets'))
        self._target_checks(targets)

        actions = [a.lower() for a in _as_list(policy.get('allowed_actions'))]
        unknown = [a for a in actions if a not in VALID_ACTIONS]
        risky = [a for a in actions if a in RISKY_ACTIONS]
        if not actions:
            self.add('allowed_actions', 'Allowed agent actions', 'warn',
                     'No `allowed_actions` declared.', f'List actions from: {", ".join(sorted(VALID_ACTIONS))}.')
        elif unknown:
            self.add('allowed_actions', 'Allowed agent actions', 'warn',
                     f'Unknown action(s): {", ".join(unknown)}.', f'Use only: {", ".join(sorted(VALID_ACTIONS))}.')
        elif risky:
            self.add('allowed_actions', 'Allowed agent actions', 'warn',
                     f'State-changing action(s) allowed: {", ".join(risky)}.',
                     'Confirm write/destructive testing is intended and limited to disposable data.')
        else:
            self.add('allowed_actions', 'Allowed agent actions', 'pass', f'Actions: {", ".join(actions)}.')

        rate = policy.get('max_requests_per_second')
        self.add('rate_limit', 'Request rate limit', 'pass' if isinstance(rate, (int, float)) and rate > 0 else 'warn',
                 f'Limit: {rate} requests/second.' if isinstance(rate, (int, float)) and rate > 0
                 else 'No positive `max_requests_per_second` declared.',
                 '' if isinstance(rate, (int, float)) and rate > 0 else 'Set `max_requests_per_second:` to cap load.')

        window = str(policy.get('test_window') or '').strip()
        self.add('test_window', 'Test window', 'pass' if window else 'warn',
                 f'Window: {window}' if window else 'No `test_window` declared.',
                 '' if window else 'Set `test_window:` so testing only happens at agreed times.')

    def _target_checks(self, targets: List[str]) -> None:
        if not targets:
            self.add('allowed_targets', 'Allowed targets', 'warn',
                     'No `allowed_targets` declared.', 'List the hosts, wildcards or CIDRs an agent may test.')
        else:
            broad = [t for t in targets if t.strip() in ('*', '*.*', '0.0.0.0/0', '::/0')]
            prod = [t for t in targets if PROD_HINT.search(_host_of(t) or t)]
            if broad:
                self.add('allowed_targets', 'Allowed targets', 'warn',
                         f'Allowlist is unrestricted: {", ".join(broad)}.', 'Replace with specific hosts or CIDRs.')
            elif prod:
                self.add('allowed_targets', 'Allowed targets', 'warn',
                         f'Production-looking target(s): {", ".join(prod)}.', 'Restrict agent testing to non-production hosts.')
            else:
                self.add('allowed_targets', 'Allowed targets', 'pass', f'{len(targets)} target(s) allowlisted.')

        if not self.web_target:
            self.add('target_authorized', 'Requested target is authorised', 'skipped',
                     'No web target supplied (--web-target / EPYON_WEBTEST_TARGET).')
            return
        host = _host_of(self.web_target)
        if not host:
            self.add('target_authorized', 'Requested target is authorised', 'warn',
                     'Could not read a hostname from the web target.', 'Pass a full URL such as https://staging.example.com.')
            return
        allowed = _allowlisted(host, targets)
        unsafe = _unsafe_address(host)
        if not allowed:
            self.add('target_authorized', 'Requested target is authorised', 'warn',
                     f'{host} is not in the policy allowlist.', 'Add the host to `allowed_targets` or pick an authorised one.')
        elif unsafe:
            self.add('target_authorized', 'Requested target is authorised', 'warn',
                     f'{host} is allowlisted but is a {unsafe}.', 'Confirm the internal target is intended.')
        else:
            self.add('target_authorized', 'Requested target is authorised', 'pass', f'{host} is allowlisted.')

    # ── Environment ──────────────────────────────────────────────────────────
    def _environment_checks(self) -> None:
        present = [n for n in CREDENTIAL_ENV_VARS if os.environ.get(n)]
        if present:
            self.add('env_secrets', 'No credentials in agent environment', 'warn',
                     f'Credential variables set (names only): {", ".join(present)}.',
                     'Run the agent in an environment without these, or with narrowly scoped tokens.')
        else:
            self.add('env_secrets', 'No credentials in agent environment', 'pass',
                     'No known credential variables are set.')

        env_files = sorted(p.name for p in self.target.glob('.env*')
                           if p.is_file() and not p.name.endswith(('.example', '.template', '.sample')))
        if env_files:
            self.add('env_files', 'No committed .env files', 'warn',
                     f'Environment file(s) present in the repository: {", ".join(env_files)}.',
                     'Remove them from the agent-visible checkout and rotate any exposed values.')
        else:
            self.add('env_files', 'No committed .env files', 'pass', 'No .env files found.')

    # ── Repository guardrails ────────────────────────────────────────────────
    def _repo_checks(self) -> None:
        owners = [self.target / p for p in ('CODEOWNERS', '.github/CODEOWNERS', 'docs/CODEOWNERS')]
        found = next((p for p in owners if p.is_file()), None)
        self.add('codeowners', 'CODEOWNERS present', 'pass' if found else 'warn',
                 f'Found {found.relative_to(self.target)}.' if found else 'No CODEOWNERS file.',
                 '' if found else 'Add CODEOWNERS so agent-authored changes need an owner review.')

        token, repo = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_PAT'), os.environ.get('GITHUB_REPOSITORY', '')
        if not token or not re.fullmatch(r'[\w.-]+/[\w.-]+', repo):
            self.add('branch_protection', 'Default branch protected', 'skipped',
                     'Needs GITHUB_TOKEN and GITHUB_REPOSITORY.')
            return
        self.add(*self._branch_protection(token, repo))

    @staticmethod
    def _branch_protection(token: str, repo: str) -> tuple:
        cid, title = 'branch_protection', 'Default branch protected'

        def get(url: str) -> Any:
            req = urllib.request.Request(url, headers={
                'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json',
                'User-Agent': 'epyon-agent-preflight'})
            with urllib.request.urlopen(req, timeout=10) as resp:  # fixed api.github.com host
                return json.load(resp)

        try:
            branch = get(f'https://api.github.com/repos/{repo}').get('default_branch', 'main')
            protection = get(f'https://api.github.com/repos/{repo}/branches/{branch}/protection')
            reviews = protection.get('required_pull_request_reviews')
            if reviews:
                return cid, title, 'pass', f'`{branch}` requires pull request reviews.', ''
            return (cid, title, 'warn', f'`{branch}` is protected but does not require reviews.',
                    'Require pull request reviews before merging.')
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return (cid, title, 'warn', 'Default branch has no protection rule.',
                        'Enable branch protection with required reviews.')
            return cid, title, 'skipped', f'Could not read branch protection (HTTP {e.code}).', ''
        except Exception as e:
            return cid, title, 'skipped', f'Could not read branch protection: {type(e).__name__}.', ''


def build_markdown(report: Dict[str, Any]) -> str:
    icon = {'pass': '✅', 'warn': '⚠️', 'skipped': '⏭️'}
    s = report['summary']
    lines = [
        f"# Agent Preflight — {report['app_name']}", '',
        f"- Overall: **{report['overall'].upper()}** (advisory, never blocks)",
        f"- Checks: {s['total_checks']} ({s['passed']} passed, {s['warnings']} warnings, {s['skipped']} skipped)",
        f"- Policy file: {report['policy_file'] or 'none'}",
        f"- Web target: {report['web_target'] or 'none supplied'}", '',
        '| Check | Status | Detail |', '|---|---|---|',
    ]
    for c in report['checks']:
        detail = c['detail'].replace('|', '\\|')
        lines.append(f"| {c['title']} | {icon.get(c['status'], '')} {c['status']} | {detail} |")
    todo = [c for c in report['checks'] if c['status'] == 'warn' and c['remediation']]
    if todo:
        lines += ['', '## Recommended fixes', '']
        lines += [f"- **{c['title']}** — {c['remediation']}" for c in todo]
    return '\n'.join(lines) + '\n'


def main() -> None:
    parser = argparse.ArgumentParser(description='Agent preflight policy check (advisory)')
    parser.add_argument('--target', required=True, help='Directory of the repository to check')
    parser.add_argument('--scan-dir', required=True, help='Output directory')
    parser.add_argument('--app-name', required=True, help='Application name')
    parser.add_argument('--web-target', default=os.environ.get('EPYON_WEBTEST_TARGET', ''),
                        help='URL an agent intends to test (default: $EPYON_WEBTEST_TARGET)')
    args = parser.parse_args()

    target_dir = Path(args.target).resolve()
    scan_dir = Path(args.scan_dir).resolve()
    if not target_dir.is_dir():
        print(f'[ERROR] Target directory does not exist: {target_dir}', file=sys.stderr)
        sys.exit(1)
    scan_dir.mkdir(parents=True, exist_ok=True)

    report = Preflight(target_dir, scan_dir, args.app_name, args.web_target).run()
    (scan_dir / 'agent-preflight-results.json').write_text(json.dumps(report, indent=2, default=str), encoding='utf-8')
    (scan_dir / 'agent-preflight-findings.md').write_text(build_markdown(report), encoding='utf-8')

    s = report['summary']
    print(f"[INFO] Preflight overall: {report['overall']} "
          f"({s['passed']} passed, {s['warnings']} warnings, {s['skipped']} skipped)")
    for c in report['checks']:
        if c['status'] == 'warn':
            print(f"[WARN] {c['title']}: {c['detail']}")


if __name__ == '__main__':
    main()
