#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_candidate_0008_policy_acceptance_test.py
#
# revision history:
# 20261113 (NE): Correct YAML scalar decoding and strictly scope staging ALLOW rules.
# 20261113 (NE): Add fail-closed Anubis policy and application-path acceptance inventory.
#
# purpose: Produce an evidence-backed review report for candidate 0008 without
#          changing active services, deploying policies, or granting exceptions.
#          Optionally rerun the previously passing full-chain security regression.
#
# safety: Static mode is read-only and needs no root. Runtime mode invokes only
#         the separately reviewed disposable regression test via explicit sudo.
#         This is a release-review gate, not production certification.
#
# Import standard Python libraries only.
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# Define all production-scope hosts precisely.
HOSTS = (
    'publisher.example.test', 'www.research.example.test', 'research.example.test',
    'www.publisher.example.test', 'conference.example.test', 'images.example.test',
    'www.conference.example.test', 'www.images.example.test',
    'www.git.example.test', 'git.example.test', 'data.example.test',
    'www.data.example.test', 'admin.example.test',
)
SOLD = ('retired.example.test', 'www.retired.example.test')
ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / 'staging/production-cutover/frontend-candidate-0008'
POLICY = ROOT / 'config/anubis/staging-policy.yaml'
REGRESSION = ROOT / 'tests/isip_waf_candidate_0008_combined_security_test.py'

# List specifically known application paths and review-sensitive behaviors.
# Avoid assuming an endpoint is functional, anonymous, or safe to exempt.
APPLICATION_PATHS = (
    ('research.example.test', '/', 'root_baseline', '200'),
    ('www.publisher.example.test', '/', 'root_baseline', '200'),
    ('www.conference.example.test', '/', 'root_baseline', '200'),
    ('www.data.example.test', '/', 'root_baseline', '200'),
    ('git.example.test', '/', 'existing_error', '503'),
    ('admin.example.test', '/', 'authentication_required', '401'),
    ('research.example.test', '/projects/biofilm_image_library/', 'redirect_target', None),
    ('research.example.test', '/projects/neuronix/analytics/awstats_public/awstats_bytes.json', 'research_json_client', None),
    ('git.example.test', '/users/sign_in', 'login_flow', None),
    ('admin.example.test', '/index.php', 'authenticated_app', None),
    ('www.publisher.example.test', '/robots.txt', 'robot_metadata', None),
    ('www.publisher.example.test', '/favicon.ico', 'favicon', None),
)

# Compute a content hash without changing the file.
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

# Refuse symlink traversal in the candidate or evidence.
def safe_files(path):
    if path.is_symlink() or not path.is_dir():
        raise ValueError('Missing or linked candidate directory')
    for item in path.rglob('*'):
        if item.is_symlink() or not (item.is_file() or item.is_dir()):
            raise ValueError('Unexpected linked or special candidate entry: ' + str(item))

# Verify SHA256SUMS exactly against real candidate files.
def verify_sums(path):
    sums = path / 'SHA256SUMS'
    if not sums.is_file() or sums.is_symlink():
        raise ValueError('Missing SHA256SUMS')
    recorded = {}
    for line in sums.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([^\s]+)', line)
        if not match:
            raise ValueError('Malformed candidate checksum entry')
        rel = Path(match.group(2))
        if rel.is_absolute() or '..' in rel.parts or match.group(2) in recorded:
            raise ValueError('Unsafe or duplicate candidate checksum entry')
        recorded[match.group(2)] = match.group(1)
    runtime = {'nginx.pid', 'nginx-error.log', 'nginx-access.log'}
    actual = {p.relative_to(path).as_posix(): sha(p) for p in path.rglob('*')
              if p.is_file() and p.name not in runtime and p.name != 'SHA256SUMS'}
    if recorded != actual:
        raise ValueError('Candidate checksum mismatch or missing file')
    return len(actual)

# Verify that the exact 13 virtual hosts use the intended socket.
def verify_candidate():
    safe_files(CANDIDATE)
    count = verify_sums(CANDIDATE)
    manifest = json.loads((CANDIDATE / 'manifest.json').read_text())
    nginx = (CANDIDATE / 'nginx/nginx.conf').read_text()
    env = (CANDIDATE / 'anubis/anubis.env.template').read_text()
    if manifest.get('status') != 'non-deployable' or manifest.get('production_activation_allowed') is not False:
        raise ValueError('Candidate does not fail closed')
    if manifest.get('frontend_transport') != 'unix':
        raise ValueError('Candidate is not Unix socket based')
    socket_proxy = 'proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;'
    if nginx.count(socket_proxy) != len(HOSTS):
        raise ValueError('Expected exactly 13 protected Unix-socket proxy routes')
    if any(host in nginx or host in env for host in SOLD):
        raise ValueError('Sold hostname appears in protected candidate')
    if any(host not in nginx for host in HOSTS):
        raise ValueError('Protected hostname missing from Nginx config')
    if 'TARGET_INSECURE_SKIP_VERIFY=false' not in env or 'SOCKET_MODE=0660' not in env:
        raise ValueError('Backend verification or socket mode is not set')
    return {'candidate': CANDIDATE.name, 'checksum_files': count,
            'candidate_manifest_sha256': sha(CANDIDATE / 'manifest.json'),
            'protected_hosts': list(HOSTS), 'sold_hosts_excluded': list(SOLD)}

# Decode only the scalar subset required by the reviewed staging policy.
# Strip YAML outer quotes as a matched pair; never strip quotes belonging to
# the embedded Anubis expression. Refuse unsupported YAML features.
def policy_scalar(raw):
    value = raw.strip()
    if not value:
        raise ValueError('Empty policy scalar')
    if value[0] in ("'", '"'):
        delimiter = value[0]
        if len(value) < 2 or value[-1] != delimiter:
            raise ValueError('Unterminated YAML scalar')
        inner = value[1:-1]
        if delimiter == "'":
            return inner.replace("''", "'")
        # The reviewed subset deliberately does not interpret YAML escapes.
        if '\\' in inner:
            raise ValueError('Unsupported YAML escape in policy scalar')
        return inner
    if any(ch in value for ch in ('#', '{', '}', '[', ']', '&', '*', '!', '\\')):
        raise ValueError('Unsupported policy scalar syntax')
    return value

# Apply strict, staging-only allowlist checks without claiming Anubis-native
# validation or automatically approving any application owner exemptions.
def policy_audit(path):
    if not path.exists():
        return {'status': 'BLOCKED', 'reason': 'Reviewed staging policy missing',
                'rules': [], 'issues': ['Reviewed staging policy missing']}
    if path.is_symlink() or not path.is_file():
        raise ValueError('Policy must be a regular non-symlink file')
    data = path.read_text()
    rules = []
    problems = []
    current = None
    for lineno, raw in enumerate(data.splitlines(), 1):
        found = re.fullmatch(r'  - name: ([A-Za-z0-9_-]+)\s*', raw)
        if found:
            current = {'name': found.group(1)}
            rules.append(current)
            continue
        if current is None:
            continue
        match = re.fullmatch(r'    (expression|action):\s*(.*?)\s*', raw)
        if match:
            key = match.group(1)
            if key in current:
                problems.append('Duplicate ' + key + ': ' + current['name'])
            try:
                current[key] = policy_scalar(match.group(2))
            except ValueError as error:
                problems.append('Line {}: {}'.format(lineno, error))
            continue
        # An additional bot rule field is not automatically trusted.
        # Nested challenge settings are permitted only for the final rule.
        if re.match(r'^    [A-Za-z_-]+:', raw) and not re.match(r'^    challenge:\s*$', raw):
            problems.append('Unrecognized rule field at line {}'.format(lineno))

    # Exact names and expressions must match, not merely the path literal.
    # These are static, staging-only allowances, not approved production policy.
    allow = {
        'stage-robots-metadata': 'path == "/robots.txt"',
        'stage-favicon': 'path == "/favicon.ico"',
    }
    if not rules:
        problems.append('No parseable policy rules found')
    if len({item['name'] for item in rules}) != len(rules):
        problems.append('Duplicate rule name')
    for idx, rule in enumerate(rules):
        name = rule['name']
        action = rule.get('action')
        expression = rule.get('expression')
        if action == 'ALLOW' and (name not in allow or expression != allow[name]):
            problems.append('Unapproved ALLOW: ' + name)
        elif action not in ('ALLOW', 'CHALLENGE', 'DENY'):
            problems.append('Unknown action: ' + name)
        if expression is None:
            problems.append('Missing expression: ' + name)
        if action == 'CHALLENGE' and expression == 'true' and idx != len(rules) - 1:
            problems.append('Catch-all challenge must be last')
        if action == 'ALLOW' and idx == len(rules) - 1:
            problems.append('ALLOW cannot be the final rule')
    if not rules or rules[-1].get('name') != 'stage-challenge' or \
            rules[-1].get('action') != 'CHALLENGE' or rules[-1].get('expression') != 'true':
        problems.append('Missing final named catch-all CHALLENGE')
    if not re.search(r'^\s*CHALLENGE:\s*429\s*$', data, re.MULTILINE):
        problems.append('Missing challenge HTTP 429 setting')
    return {'status': 'PASS' if not problems else 'BLOCKED',
            'sha256': sha(path), 'rules': rules, 'issues': problems,
            'scope': 'static staging-policy lint only; not Anubis binary validation',
            'allow_scope': 'Only exact /robots.txt and /favicon.ico in staging; owner review remains required'}

# Require operator-reviewed per-path evidence; a passing root URL never
# implicitly approves a login, API, robots, or research download path.
def paths_audit(acceptance):
    received = {}
    if acceptance is not None:
        if acceptance.is_symlink() or not acceptance.is_file():
            raise ValueError('Acceptance input must be a regular file')
        content = json.loads(acceptance.read_text())
        if not isinstance(content, dict) or not isinstance(content.get('observations'), list):
            raise ValueError('Acceptance JSON must contain observations array')
        for item in content['observations']:
            if not isinstance(item, dict):
                raise ValueError('Observation must be an object')
            key = (item.get('host'), item.get('path'))
            if key in received:
                raise ValueError('Duplicate path observation')
            received[key] = item
    results = []
    for host, path, category, baseline in APPLICATION_PATHS:
        observation = received.get((host, path))
        status = 'UNTESTED'
        if observation is not None:
            # Require explicit provenance, current test evidence and user approval.
            if observation.get('verified') is True and observation.get('owner_approved') is True \
                    and observation.get('evidence') and observation.get('test_method') \
                    and isinstance(observation.get('observed_http_status'), int):
                if baseline is None or observation['observed_http_status'] == int(baseline):
                    status = 'REVIEWED'
                else:
                    status = 'MISMATCH'
            else:
                status = 'NEEDS_REVIEW'
        results.append({'host': host, 'path': path, 'category': category,
                        'known_root_baseline_status': baseline, 'acceptance': status})
    return results

# Optionally rerun the established same-chain security test without changing
# its files; a child process is invoked only with explicit --runtime-regression.
def regression_run():
    if not REGRESSION.is_file() or REGRESSION.is_symlink():
        raise ValueError('Missing approved Patch 14b regression')
    if os.geteuid() != 0:
        raise ValueError('Runtime regression requires explicit sudo')
    result = subprocess.run([sys.executable, str(REGRESSION)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, timeout=300)
    markers = ('[PASS] 13/13 verified Apache TLS response comparisons',
               '[PASS] Actual private firewall ban blocks attacker; benign client reaches Apache TLS',
               '[PASS] Fail2Ban unban removed rule and restored frontend HTTPS connectivity',
               '[PASS] Private network namespace exited; its firewall rules were discarded')
    return {'exit_code': result.returncode, 'passed': result.returncode == 0 and
            all(marker in result.stdout for marker in markers),
            'missing_markers': [marker for marker in markers if marker not in result.stdout],
            'log': result.stdout}

# Write files into an operator-selected output directory only; never mutate
# the candidate, systemd, /etc, or runtime firewall settings in static mode.
def main():
    parser = argparse.ArgumentParser(description='Fail-closed candidate-0008 policy/application acceptance audit')
    parser.add_argument('--acceptance', type=Path, help='Optional reviewed path observations JSON')
    parser.add_argument('--output', type=Path, help='Evidence directory (must not already exist)')
    parser.add_argument('--runtime-regression', action='store_true',
                        help='Explicitly run existing disposable Patch 14b test; requires sudo')
    args = parser.parse_args()
    report = {'schema': 'isip-waf-policy-acceptance-v1', 'timestamp_utc':
              datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'production_deployable': False, 'runtime_regression': None,
              'limitations': ['No browser challenge completion demonstrated',
                  'Path observations require owner confirmation and test evidence',
                  'REDIRECT_DOMAINS, API and authentication exemptions need individual review',
                  'Production listener handoff and host backend firewall are untested']}
    candidate_ok = True
    try:
        report['candidate'] = verify_candidate()
        print('[PASS] Candidate 0008 integrity, 13 hosts and sold-domain exclusion')
    except Exception as error:
        report['candidate_error'] = str(error)
        print('[FAIL] Candidate: ' + str(error))
        candidate_ok = False
    report['policy'] = policy_audit(POLICY)
    print('[{}] Staging Anubis policy static audit'.format(report['policy']['status']))
    report['application_paths'] = paths_audit(args.acceptance)
    counts = {value: sum(item['acceptance'] == value for item in report['application_paths'])
              for value in ('REVIEWED', 'UNTESTED', 'NEEDS_REVIEW', 'MISMATCH')}
    report['path_counts'] = counts
    print('[INFO] Application paths: {} reviewed / {} total'.format(counts['REVIEWED'], len(report['application_paths'])))
    if args.runtime_regression:
        report['runtime_regression'] = regression_run()
        print('[{}] Combined DynamicUser/TLS/Fail2Ban regression'.format(
            'PASS' if report['runtime_regression']['passed'] else 'FAIL'))
    ready = (candidate_ok and report['policy']['status'] == 'PASS' and
             counts['REVIEWED'] == len(APPLICATION_PATHS) and
             (report['runtime_regression'] is None or report['runtime_regression']['passed']))
    report['policy_and_path_review_complete'] = ready
    report['status'] = 'REVIEW_COMPLETE_NON_DEPLOYABLE' if ready else 'BLOCKED_INCOMPLETE_REVIEW'
    if args.output is not None:
        path = args.output.expanduser()
        if path.exists() or path.is_symlink():
            raise ValueError('Refusing to overwrite evidence directory')
        path.mkdir(mode=0o700, parents=False)
        output = dict(report)
        if output['runtime_regression'] is not None:
            (path / 'runtime.log').write_text(output['runtime_regression'].pop('log'))
        (path / 'result.json').write_text(json.dumps(output, indent=2, sort_keys=True) + '\n')
        print('[INFO] Evidence: ' + str(path / 'result.json'))
    print('[{}] {}'.format('PASS' if ready else 'BLOCKED', report['status']))
    return 0 if ready else 2

# Run only from an explicit invocation.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print('[FAIL] ' + str(exc), file=sys.stderr)
        sys.exit(1)

# end of file
