#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_anubis_integration_test.py
#
# revision history:
# 20261106 (NE): isolate the complete 15-domain Nginx/Anubis/Apache chain.
#
# Reuse the verified two-server test's builders and request assertions.
# Replace its direct proxy with Anubis; use a disposable signing key and
# explicit allow-only policy. No production service/configuration changes.
# This does NOT test challenges, Fail2Ban, or live application behavior.
# Python 3.6 compatible.
#------------------------------------------------------------------------------

# import standard libraries
#
import importlib.util
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

# define paths and service listeners
#
ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / 'staging/production-cutover'
PREVIOUS = ROOT / 'tests/isip_waf_nginx_apache_integration_test.py'
ANUBIS = shutil.which('anubis')
ANUBIS_HOST = '127.0.0.1'
ANUBIS_PORT = 18924
METRICS_PORT = 19091

# report a controlled failure
#
def fail(message):
    raise RuntimeError(message)

# load only our existing, already-tested local builder
#
def load_previous():
    if not PREVIOUS.is_file() or PREVIOUS.is_symlink():
        fail('Prior Nginx -> Apache integration test is missing')
    spec = importlib.util.spec_from_file_location('isip_waf_previous_test', str(PREVIOUS))
    if spec is None or spec.loader is None:
        fail('Cannot import existing test')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

# refuse occupied listeners, including wildcard/IPv6 listeners
#
def check_ports():
    result = subprocess.run(['ss', '-H', '-lnt'], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True)
    if result.returncode != 0:
        fail('Cannot inspect listener ports')
    for row in result.stdout.splitlines():
        fields = row.split()
        if len(fields) >= 4:
            port = fields[3].rsplit(':', 1)[-1]
            if port in (str(ANUBIS_PORT), str(METRICS_PORT)):
                fail('Proposed Anubis port is already listening: ' + fields[3])
    for port in (ANUBIS_PORT, METRICS_PORT):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            if probe.connect_ex((ANUBIS_HOST, port)) == 0:
                fail('Anubis listener already active: {}'.format(port))

# replace only the 15 upstream proxy targets in a disposable nginx.conf
#
def route_nginx_to_anubis(config):
    text = config.read_text()
    old = ('proxy_pass https://127.0.0.1:18443;\n'
           '            proxy_ssl_server_name on;\n'
           '            proxy_ssl_name $host;\n'
           '            proxy_ssl_verify off;')
    new = 'proxy_pass http://127.0.0.1:{};'.format(ANUBIS_PORT)
    count = text.count(old)
    if count != 15:
        fail('Expected 15 direct Apache upstream blocks; found {}'.format(count))
    text = text.replace(old, new)
    if re.search(r'proxy_pass\s+https://127\.0\.0\.1:18443', text):
        fail('Direct backend proxy remains in Nginx configuration')
    config.write_text(text)
    print('[PASS] All 15 Nginx proxy targets now point to isolated Anubis')

# provide explicit ALLOW policy for routing-only tests
#
def make_policy(work):
    policy = work / 'anubis-policy.yaml'
    policy.write_text(
        '# Routing-only experiment. NEVER deploy as security policy.\n'
        'bots:\n'
        '  - name: rehearsal-allow-all\n'
        '    path_regex: .*\n'
        '    action: ALLOW\n'
        '# end of file\n'
    )
    policy.chmod(0o600)
    return policy

# construct a process-local environment; no production Anubis env file
#
def make_env(work, policy):
    env = {}
    for name in ('PATH', 'HOME', 'LANG', 'LC_ALL', 'TZ', 'SSL_CERT_FILE'):
        if name in os.environ:
            env[name] = os.environ[name]
    env.update({
        'BIND': '{}:{}'.format(ANUBIS_HOST, ANUBIS_PORT),
        'METRICS_BIND': '{}:{}'.format(ANUBIS_HOST, METRICS_PORT),
        'TARGET': 'https://127.0.0.1:18443',
        'TARGET_SNI': 'auto',
        # Only for the self-signed disposable Apache certificate.
        'TARGET_INSECURE_SKIP_VERIFY': 'true',
        'POLICY_FNAME': str(policy),
        'ED25519_PRIVATE_KEY_HEX': os.urandom(32).hex(),
        'COOKIE_DYNAMIC_DOMAIN': 'true',
    })
    return env

# stop only a process group created by this test
#
def stop(proc):
    if proc is None:
        return
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()

# inspect only private logs when failures occur
#
def show_logs(work):
    for name in ('apache-stdout.log', 'anubis-stdout.log', 'nginx-stdout.log',
                 'nginx-error.log', 'apache-logs/error_log'):
        path = work / name
        if path.is_file():
            print('[INFO] {}:\n{}'.format(name,
                  path.read_text(errors='replace')[-1800:]))

# test start order and all domain-specific upstream markers
#
def main():
    if os.geteuid() == 0:
        fail('Run as the non-root project user')
    if not ANUBIS:
        fail('Anubis executable unavailable')
    old = load_previous()
    names = old.preflight()
    check_ports()
    if BASE.is_symlink() or not BASE.is_dir():
        fail('Cutover staging directory unavailable')
    print('[PASS] All three service ports are available and inventories agree')
    work = Path(tempfile.mkdtemp(prefix='nginx-anubis-apache.', dir=str(BASE)))
    apache = anubis = nginx = None
    opened = []
    success = False
    try:
        crt, key = old.certificate(work)
        apache_conf = old.apache_config(work, names, crt, key)
        nginx_conf = old.nginx_config(work, crt, key)
        route_nginx_to_anubis(nginx_conf)
        policy = make_policy(work)
        old.check([old.HTTPD, '-t', '-f', str(apache_conf)], 'Apache')
        old.check([old.NGINX, '-t', '-e', str(work / 'bootstrap.log'),
                   '-p', str(work) + '/', '-c', str(nginx_conf)], 'Nginx')
        for name in ('apache-stdout.log', 'anubis-stdout.log', 'nginx-stdout.log'):
            opened.append((work / name).open('w'))
        apache = subprocess.Popen([old.HTTPD, '-X', '-f', str(apache_conf)],
                                  stdout=opened[0], stderr=subprocess.STDOUT,
                                  start_new_session=True)
        anubis = subprocess.Popen([ANUBIS], env=make_env(work, policy),
                                  cwd=str(work), stdout=opened[1],
                                  stderr=subprocess.STDOUT, start_new_session=True)
        nginx = subprocess.Popen([old.NGINX, '-e', str(work / 'bootstrap.log'),
                                  '-p', str(work) + '/', '-c', str(nginx_conf),
                                  '-g', 'daemon off; master_process off;'],
                                 stdout=opened[2], stderr=subprocess.STDOUT,
                                 start_new_session=True)
        old.verify_requests((apache, anubis, nginx), names)
        print('[PASS] All 15 domains traversed Nginx -> Anubis -> Apache')
        print('[INFO] Policy was ALLOW-only; challenges and denials NOT tested')
        success = True
    finally:
        stop(nginx)
        stop(anubis)
        stop(apache)
        for item in opened:
            item.close()
        # Always delete generated private-key material and other disposable files.
        if success:
            shutil.rmtree(str(work))
            print('[PASS] All three processes stopped; temporary credentials removed')
        else:
            show_logs(work)
            shutil.rmtree(str(work))
            print('[INFO] Test failed; temporary directory and keys removed')
        print('[INFO] No production services/configurations intentionally changed')
    print('[BLOCKED] Challenge policies, applications, client IP, Fail2Ban and rollback untested')
    return 0

# invoke test
#
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print('[FAIL] {}'.format(error))
        sys.exit(1)

# end of file
