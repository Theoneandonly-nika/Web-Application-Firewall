#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_anubis_policy_test.py
#
# revision history:
# 20261106 (NE): exercise isolated Anubis ALLOW, DENY and CHALLENGE rules.
#
# Reuse the verified three-process integration rehearsal with a disposable
# policy. No firewall, Fail2Ban, public ports or production configuration.
# Python 3.6 compatible.
#------------------------------------------------------------------------------

# import standard libraries
#
import importlib.util
from pathlib import Path
import subprocess
import sys
import time

# identify the two existing, validated local test scripts
#
ROOT = Path(__file__).resolve().parent.parent
THREE = ROOT / 'tests/isip_waf_anubis_integration_test.py'

# load a local test module by an exact path, without executing its main block
#
def load_module(path, name):
    if not path.is_file() or path.is_symlink():
        raise RuntimeError('Missing regular test file: ' + str(path))
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError('Unable to load test module: ' + str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

# create an allow rule for the established 15-host markers, plus precisely
# scoped denial and challenge rules. All other paths retain default behavior.
#
def make_policy(work):
    policy = work / 'anubis-policy.yaml'
    policy.write_text(
        '# ISOLATED POLICY TEST ONLY; NOT FOR PRODUCTION\n'
        'bots:\n'
        '  - name: rehearsal-allow-index\n'
        '    path_regex: ^/index\\.html$\n'
        '    action: ALLOW\n'
        '  - name: rehearsal-deny\n'
        '    path_regex: ^/deny-check$\n'
        '    action: DENY\n'
        '  - name: rehearsal-challenge\n'
        '    path_regex: ^/challenge-check$\n'
        '    action: CHALLENGE\n'
        '    challenge:\n'
        '      algorithm: metarefresh\n'
        '      difficulty: 1\n'
        'status_codes:\n'
        '  DENY: 403\n'
        '  CHALLENGE: 200\n'
        '# end of file\n'
    )
    policy.chmod(0o600)
    return policy

# query one path through the isolated Nginx endpoint, keeping the hostname
# and SNI. Never follow redirects or save cookies or response bodies to disk.
#
def request(old, processes, name, path):
    last = None
    for attempt in range(20):
        if any(proc.poll() is not None for proc in processes):
            raise RuntimeError('A rehearsal process exited unexpectedly')
        result = subprocess.run([
            old.CURL, '--silent', '--show-error', '--insecure',
            '--noproxy', '*', '--connect-timeout', '1', '--max-time', '4',
            '--resolve', '{}:{}:{}'.format(name, old.NGINX_PORT, old.HOST),
            '--output', '-', '--write-out', '\n%{http_code}',
            'https://{}:{}{}'.format(name, old.NGINX_PORT, path),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True)
        body, sep, status = result.stdout.rpartition('\n')
        if result.returncode == 0 and sep and len(status.strip()) == 3:
            return status.strip(), body
        last = result.stderr.strip()
        time.sleep(0.2)
    raise RuntimeError('Request failed on {}: {}'.format(path, last))

# reuse the original 15-domain success assertions, then test isolated
# denial and challenge paths without presuming that HTTP 200 means ALLOW.
#
def add_policy_checks(old):
    original_verify = old.verify_requests

    def verify(processes, names):
        original_verify(processes, names)
        name = names[0]
        status, body = request(old, processes, name, '/deny-check')
        if (status != '403' or 'ISIP_WAF_PROXY_' in body
                or 'anubis' not in body.lower()):
            raise RuntimeError('DENY rule not verified (HTTP {})'.format(status))
        print('[PASS] DENY rule blocked the request (HTTP 403)')

        status, body = request(old, processes, name, '/challenge-check')
        if (status != '200' or 'ISIP_WAF_PROXY_' in body
                or 'anubis' not in body.lower()):
            raise RuntimeError('CHALLENGE page not verified (HTTP {})'.format(status))
        print('[PASS] CHALLENGE returned Anubis content (HTTP 200)')
        print('[INFO] Challenge completion and token validation not tested')

    old.verify_requests = verify
    return old

# install in-memory test overrides, with no edits to the existing scripts
#
def main():
    three = load_module(THREE, 'isip_waf_three_server_test')
    prior_loader = three.load_previous
    three.make_policy = make_policy
    three.load_previous = lambda: add_policy_checks(prior_loader())
    result = three.main()
    print('[PASS] Isolated ALLOW, DENY, and CHALLENGE policy test complete')
    print('[BLOCKED] Production policy, real apps, client IP, Fail2Ban and rollback untested')
    return result

# run the test
#
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print('[FAIL] {}'.format(error))
        sys.exit(1)

# end of file
