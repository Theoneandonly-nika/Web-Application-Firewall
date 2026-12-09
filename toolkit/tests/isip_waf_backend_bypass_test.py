#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_backend_bypass_test.py
#
# revision history:
# 20261106 (NE): demonstrate private-backend bypass and direct-header risk.
#
# Purpose:
#   Inspect exposure of DISPOSABLE Anubis and Apache listeners within the
#   known passing 15-domain loopback integration harness. Test whether a
#   local client can bypass Nginx or both security proxies, and whether
#   direct Apache clients can supply a forged X-Forwarded-For address.
#
# Safety:
#   No sudo, service changes, firewall modifications, or production keys.
#   This is a detection test, NOT a mitigation or a production access test.
#   Python 3.6 compatible.
#------------------------------------------------------------------------------

# import standard libraries
#
import importlib.util
from pathlib import Path
import subprocess
import sys
import time

# locate the tested harness and document-only forged address
#
ROOT = Path(__file__).resolve().parent.parent
CLIENT_TEST = ROOT / 'tests/isip_waf_clientip_integration_test.py'
FORGED_IP = '203.0.113.77'
PORT_APACHE = 18443
PORT_ANUBIS = 18924

# report failures without claiming that an untested boundary is secure
#
def fail(message):
    raise RuntimeError(message)

# import an existing local harness without executing its main routine
#
def load(path, name):
    if not path.is_file() or path.is_symlink():
        fail('Required test missing or symlinked: {}'.format(path))
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        fail('Could not import existing harness: {}'.format(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

# request a disposable backend directly without passing through Nginx
#
def direct_request(old, processes, url, host, case_id, forged):
    command = [old.CURL, '--silent', '--show-error', '--insecure',
               '--noproxy', '*', '--connect-timeout', '2', '--max-time', '6',
               '--header', 'Host: {}'.format(host),
               '--write-out', '\n%{http_code}']
    if forged:
        command.extend(['--header', 'X-Forwarded-For: {}'.format(FORGED_IP)])
        command.extend(['--header', 'X-Real-IP: {}'.format(FORGED_IP)])
    command.append(url + '?waf_ip_test=' + case_id)
    last = None
    for attempt in range(12):
        if any(proc.poll() is not None for proc in processes):
            fail('One of the isolated test processes exited unexpectedly')
        last = subprocess.run(command, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True)
        body, marker, code = last.stdout.rpartition('\n')
        if last.returncode == 0 and marker and code.strip().isdigit():
            return code.strip(), body.strip()
        time.sleep(0.2)
    fail('Direct request failed: {}'.format(last.stderr[-600:]))

# inspect only test-generated Apache access-log evidence
#
def apache_record(client_test, work, case_id):
    path = work / 'apache-logs/clientip.log'
    return client_test.record_for(path, '?waf_ip_test=' + case_id)

# add exposure probes after the already passing 15-domain attribution tests
#
def add_exposure_checks(client_test, old, hosts):
    previous = old.verify_requests

    def verify(processes, actual_hosts):
        previous(processes, actual_hosts)
        if hosts != actual_hosts:
            fail('Unexpected change to tested hostname inventory')
        work = client_test.TEST_WORK['path']
        if work is None or not work.is_dir():
            fail('Disposable test work directory unavailable')
        host = actual_hosts[0]
        expected_body = 'ISIP_WAF_PROXY_01_OK'

        # A local process can reach Apache without Nginx or Anubis.
        #
        status, body = direct_request(
            old, processes,
            'https://127.0.0.1:{}/index.html'.format(PORT_APACHE),
            host, 'direct_apache', False)
        if status == '200' and body == expected_body:
            print('[EXPOSURE] Direct local Apache HTTPS request bypassed both proxies')
        else:
            print('[INFO] Direct local Apache response: HTTP {}'.format(status))

        # A direct local client sends a forged address to mod_remoteip.
        #
        status, body = direct_request(
            old, processes,
            'https://127.0.0.1:{}/index.html'.format(PORT_APACHE),
            host, 'forged_apache', True)
        if status != '200' or body != expected_body:
            print('[INFO] Direct Apache forged-header probe returned HTTP {}'.format(status))
        else:
            record = apache_record(client_test, work, 'forged_apache')
            if 'client={} peer=127.0.0.1 status=200'.format(FORGED_IP) in record:
                print('[EXPOSURE] Direct local Apache connection spoofed effective client IP')
                print('[INFO] Evidence: {}'.format(record))
            elif 'client=127.0.0.1 peer=127.0.0.1 status=200' in record:
                print('[PASS] Apache retained real loopback address for direct forged request')
            else:
                fail('Unrecognized Apache client attribution: {}'.format(record))

        # A direct local client may also bypass Nginx and reach Anubis.
        #
        status, body = direct_request(
            old, processes,
            'http://127.0.0.1:{}/index.html'.format(PORT_ANUBIS),
            host, 'direct_anubis', False)
        if status == '200' and body == expected_body:
            print('[EXPOSURE] Direct local Anubis request bypassed Nginx')
        else:
            print('[INFO] Direct local Anubis response: HTTP {}'.format(status))

        print('[PASS] Disposable backend boundary probes completed')
        print('[BLOCKED] Real deployment access controls, peer authentication, and external access remain untested')
        print('[INFO] Loopback binding prevents direct remote TCP access, not access by other local processes')

    old.verify_requests = verify

# reuse existing validated launch and cleanup rather than inventing processes
#
def main():
    client_test = load(CLIENT_TEST, 'isip_waf_clientip_for_bypass')
    original_add = client_test.add_identity_checks

    def add_with_probes(old, names):
        original_add(old, names)
        add_exposure_checks(client_test, old, names)

    client_test.add_identity_checks = add_with_probes
    result = client_test.main()
    print('[PASS] Backend exposure rehearsal finished (exposures are NOT security passes)')
    return result

# start the test
#
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print('[FAIL] {}'.format(error))
        sys.exit(1)

# end of file
