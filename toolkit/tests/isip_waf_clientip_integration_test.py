#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_clientip_integration_test.py
#
# revision history:
# 20261106 (NE): test proxy client identity and forged headers on 15 domains.
#
# Reuses the passing isolated Nginx -> Anubis -> Apache harness.
# Installs mod_remoteip ONLY in the generated disposable Apache configuration.
# Sends forged X-Forwarded-For/X-Real-IP headers through Nginx and checks
# both Nginx and Apache logs for each of the 15 domain-specific requests.
# No privileged access, firewall, Fail2Ban, or production configuration changes.
# This loopback test does NOT establish real public-IP propagation, nor prove
# that other local users/processes cannot directly reach private backends.
# Python 3.6 compatible.
#------------------------------------------------------------------------------

# import standard libraries
#
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import time

# resolve the existing tested harnesses and the module installation
#
ROOT = Path(__file__).resolve().parent.parent
THREE = ROOT / 'tests/isip_waf_anubis_integration_test.py'
REMOTEIP_MODULE = Path('/usr/lib64/httpd/modules/mod_remoteip.so')
LOGCONFIG_MODULE = Path('/usr/lib64/httpd/modules/mod_log_config.so')
FAKE_XFF = '203.0.113.77'
FAKE_REAL = '198.51.100.25'
LOCAL_CLIENT = '127.0.0.1'
TEST_WORK = {'path': None}

# fail explicitly on an unmet security assertion
#
def fail(message):
    raise RuntimeError(message)

# import only a named, local rehearsal script; do not run its main block
#
def load_module(path, name):
    if not path.is_file() or path.is_symlink():
        fail('Expected local test file is missing: ' + str(path))
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        fail('Could not import local test file: ' + str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

# enable request attribution and access logs ONLY in disposable Apache
#
def instrument_apache(old):
    original = old.apache_config

    def build(work, names, crt, key):
        path = original(work, names, crt, key)
        text = path.read_text()
        anchor = 'LoadModule ssl_module "{}/mod_ssl.so"'.format(old.MODULES)
        if text.count(anchor) != 1:
            fail('Disposable Apache load-module insertion point changed')
        if not REMOTEIP_MODULE.is_file() or not LOGCONFIG_MODULE.is_file():
            fail('Apache remoteip or log_config module is not installed')
        extra = [
            'LoadModule remoteip_module "{}"'.format(REMOTEIP_MODULE),
            'LoadModule log_config_module "{}"'.format(LOGCONFIG_MODULE),
            'RemoteIPHeader X-Forwarded-For',
            'RemoteIPInternalProxy 127.0.0.1',
            'LogFormat "id=%q client=%a peer=%{c}a status=%>s" waf_ip',
            'CustomLog "{}" waf_ip'.format(work / 'apache-logs/clientip.log'),
        ]
        text = text.replace(anchor, anchor + '\n' + '\n'.join(extra))
        path.write_text(text)
        print('[PASS] Disposable Apache configured with mod_remoteip and client/peer logging')
        return path

    old.apache_config = build

# log actual peer address and original supplied headers at the first proxy
#
def instrument_nginx(old):
    original = old.nginx_config

    def build(work, crt, key):
        path = original(work, crt, key)
        TEST_WORK['path'] = work
        text = path.read_text()
        if text.count('access_log off;') != 1:
            fail('Expected one disabled Nginx access log in disposable config')
        log_path = work / 'nginx-clientip.log'
        text = text.replace(
            'access_log off;',
            'access_log {} waf_ip;'.format(log_path), 1)
        anchor = re.search(r'^(http\s*\{)[ \t]*$', text, flags=re.M)
        if anchor is None:
            fail('Nginx http block missing in disposable config')
        logformat = (
            "\n    log_format waf_ip 'id=$arg_waf_ip_test "
            "client=$remote_addr incoming_xff=$http_x_forwarded_for "
            "incoming_real=$http_x_real_ip status=$status';")
        text = text[:anchor.end()] + logformat + text[anchor.end():]
        path.write_text(text)
        print('[PASS] Disposable Nginx configured to log client peer and incoming headers')
        return path

    old.nginx_config = build

# issue an HTTPS request through the real 15-domain generated frontend
#
def request(old, processes, name, case_id, forged):
    command = [
        old.CURL, '--silent', '--show-error', '--insecure', '--noproxy', '*',
        '--connect-timeout', '2', '--max-time', '6',
        '--resolve', '{}:{}:{}'.format(name, old.NGINX_PORT, old.HOST),
        '--write-out', '\n%{http_code}',
    ]
    if forged:
        command.extend(['--header', 'X-Forwarded-For: ' + FAKE_XFF,
                        '--header', 'X-Real-IP: ' + FAKE_REAL])
    command.append('https://{}:{}/index.html?waf_ip_test={}'.format(
        name, old.NGINX_PORT, case_id))
    for attempt in range(20):
        if any(proc.poll() is not None for proc in processes):
            fail('One of the isolated test processes exited')
        result = subprocess.run(command, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True)
        body, sep, status = result.stdout.rpartition('\n')
        if result.returncode == 0 and sep and status.strip().isdigit():
            return status.strip(), body.strip()
        time.sleep(0.2)
    fail('Curl request failed for {}: {}'.format(name, result.stderr[-500:]))

# locate the fresh request entry by unique query marker; reject ambiguity
#
def record_for(path, case_id):
    if not path.is_file():
        fail('Expected test access log missing: ' + str(path))
    selected = [line for line in path.read_text(errors='replace').splitlines()
                if 'id={}'.format(case_id) in line]
    if len(selected) != 1:
        fail('Expected one fresh log entry for {}, found {} in {}'.format(
            case_id, len(selected), path.name))
    return selected[0]

# require both server logs to identify the connection, not a forged IP
#
def assert_case(work, case_id, forged):
    nginx = record_for(work / 'nginx-clientip.log', case_id)
    apache = record_for(work / 'apache-logs/clientip.log', '?' + 'waf_ip_test=' + case_id)
    expected_nginx = 'client={}'.format(LOCAL_CLIENT)
    expected_apache = 'client={} peer={} status=200'.format(LOCAL_CLIENT, LOCAL_CLIENT)
    if expected_nginx not in nginx:
        fail('Nginx did not record the actual loopback connection: ' + nginx)
    if expected_apache not in apache:
        fail('Apache effective address / peer mismatch: ' + apache)
    if ('client=' + FAKE_XFF) in apache or ('client=' + FAKE_REAL) in apache:
        fail('A forged client address was accepted by Apache: ' + apache)
    if forged:
        if 'incoming_xff={}'.format(FAKE_XFF) not in nginx:
            fail('Nginx did not observe forged X-Forwarded-For: ' + nginx)
        if 'incoming_real={}'.format(FAKE_REAL) not in nginx:
            fail('Nginx did not observe forged X-Real-IP: ' + nginx)

# add independent evidence assertions after the established 15-host test
#
def add_identity_checks(old, names):
    original = old.verify_requests

    def verify(processes, actual_names):
        original(processes, actual_names)
        if names != actual_names:
            fail('Domain list changed during test')
        folder = TEST_WORK['path']
        if folder is None or not folder.is_dir():
            fail('Disposable Nginx work directory not recorded')
        for index, name in enumerate(actual_names, 1):
            expected = 'ISIP_WAF_PROXY_{:02d}_OK'.format(index)
            for forged in (False, True):
                case_id = 'waf{:02d}{}'.format(index, 'f' if forged else 'n')
                status, body = request(old, processes, name, case_id, forged)
                if status != '200' or body != expected:
                    fail('{} {}: upstream response was not expected marker (HTTP {})'.format(
                        name, 'forged' if forged else 'normal', status))
                assert_case(folder, case_id, forged)
            print('[PASS] Normal + forged-header attribution {:02d}: {}'.format(index, name))
        print('[PASS] 30 requests verified against both Nginx and Apache logs')
        print('[INFO] Actual source was loopback; no public-IP proof is claimed')
        print('[BLOCKED] Direct local backend spoofing/bypass and Fail2Ban remain untested')

    old.verify_requests = verify

# attach only test-specific extensions; do not mutate the proven scripts
#
def main():
    three = load_module(THREE, 'isip_waf_full_chain_for_client_ip')
    prior_load = three.load_previous

    def load_instrumented():
        old = prior_load()
        instrument_apache(old)
        instrument_nginx(old)
        names = old.backend_names()
        add_identity_checks(old, names)
        return old

    three.load_previous = load_instrumented
    outcome = three.main()
    print('[PASS] Isolated 15-domain client-IP spoofing test complete')
    return outcome

# execute as a standalone check
#
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print('[FAIL] {}'.format(error))
        sys.exit(1)

# end of file
