#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_candidate_0006_runtime_test.py
#
# revision history:
# 20261113 (NE): enforce unprivileged Anubis identity with UID-bound backend ACL.
# 20261113 (NE): integrate disposable real-Nginx-event Fail2Ban enforcement.
# 20261113 (NE): enforce backend TCP ownership boundary in a private namespace.
# 20261113 (NE): audit Apache client identity against forged proxy headers.
# 20261113 (NE): add real Anubis DENY and CHALLENGE negative tests.
# 20261112 (NE): initial candidate-aware, isolated three-service acceptance.
#
# purpose:
# Run real Nginx, Anubis, and Apache inside a disposable network namespace.
# Use the staged candidate Nginx directives, rewriting only local listeners
# and runtime log/PID paths in a temporary copy. Compare full-chain responses
# with disposable Apache and the captured public baseline. Never change the
# production services, network namespace, firewall, or candidate configuration.
#-----------------------------------------------------------------------------

# Import required standard libraries.
import argparse
import json
import os
import pwd
import socket
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Reuse the existing disposable Apache backend and TLS test implementations.
import isip_waf_apache_backend_live_test as apache
import isip_waf_anubis_apache_tls_test as tls

# Resolve paths using the test file location, not the caller's working directory.
ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / 'staging/production-cutover/frontend-candidate-0006'
NGINX_SOURCE = CANDIDATE / 'nginx/nginx.conf'
MANIFEST = CANDIDATE / 'manifest.json'
EVIDENCE = CANDIDATE / 'evidence'

# Define private-only Nginx listeners within the new network namespace.
NGINX_HTTP = 18082
NGINX_HTTPS = 18444

# Define disposable security-only request paths; no real app path is modified.
DENY_PROBE = '/__isip_waf_security_deny_probe__'
CHALLENGE_PROBE = '/__isip_waf_security_challenge_probe__'

# Define a unique request path and hostile addresses for client-IP auditing.
IP_PROBE = '/__isip_waf_client_ip_audit__'
FORGED_XFF = '203.0.113.77'
FORGED_REAL = '198.51.100.88'

# Define isolated real-Nginx rate-limit test data.
F2B_PROBE = '/__isip_waf_f2b_probe__'
F2B_ZONE = 'isip_waf_probe_zone'
F2B_ATTACKER = '127.0.0.2'
F2B_BENIGN = '127.0.0.3'
F2B_JAIL = 'isip-waf-0006-rehearsal'

# Use an existing unprivileged account for disposable Anubis identity only.
# This is NOT a systemd DynamicUser or deployment UID.
ANUBIS_TEST_USER = 'nobody'

# Define forbidden sold-domain routing.
EXCLUDED = {'retired.example.test', 'www.retired.example.test'}

# Define the only externally-used tools required by this rehearsal.
TOOLS = ('unshare', 'ip', 'nginx', 'curl', 'iptables', 'fail2ban-client')

# Fail explicitly without falling back to host networking.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)

# Run a bounded subprocess and return its completed result.
def execute(argv, timeout=20):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, timeout=timeout)

# Parse names directly from the actual candidate Nginx configuration.
def candidate_hosts(content):
    names = re.findall(r'(?m)^\s*server_name\s+([^;]+);', content)
    flattened = [part for group in names for part in group.split() if part != '_']
    require(len(flattened) == 13 and len(set(flattened)) == 13,
            'Candidate must have exactly 13 distinct named server hosts')
    require(not EXCLUDED.intersection(flattened),
            'Sold domain found in the candidate Nginx server names')
    require(set(flattened) == set(apache.get_hosts()),
            'Nginx/Apache 13-host scope disagrees')
    return flattened

# Require explicit agreement between the staged manifest and configuration.
def validate_inputs():
    require(NGINX_SOURCE.is_file() and not NGINX_SOURCE.is_symlink(),
            'Candidate Nginx source is missing or is a symlink')
    require(MANIFEST.is_file() and not MANIFEST.is_symlink(),
            'Candidate manifest is missing or is a symlink')
    manifest = json.loads(MANIFEST.read_text())
    source = NGINX_SOURCE.read_text()
    hosts = candidate_hosts(source)
    require(manifest.get('status') == 'non-deployable',
            'Candidate must still be marked non-deployable')
    require(manifest.get('named_https_hosts') == 13,
            'Manifest host count disagrees')
    require(set(manifest.get('waf_scope_exclusions', {}).get('hostnames', [])) == EXCLUDED,
            'Manifest sold-host exclusions disagree')
    require(manifest.get('anubis_bind') == '127.0.0.1:18924',
            'Anubis bind differs from the reviewed contract')
    require(manifest.get('apache_http_backend') == '127.0.0.1:18081',
            'Apache HTTP backend differs from the reviewed contract')
    require(manifest.get('apache_https_backend') == '127.0.0.1:18443',
            'Apache HTTPS backend differs from the reviewed contract')
    require('proxy_pass http://127.0.0.1:18924;' in source,
            'Nginx Anubis proxy target missing')
    require('proxy_pass http://127.0.0.1:18081;' in source,
            'Nginx HTTP Apache proxy target missing')
    return source, hosts

# Rewrite the candidate only into a disposable private configuration.
def build_nginx(root, source):
    candidate_prefix = str(CANDIDATE)
    require(source.count('listen 198.51.100.11:80 default_server;') == 1,
            'Unexpected Nginx HTTP listener layout')
    require(source.count('listen 443 ssl') == 14,
            'Unexpected Nginx HTTPS listener layout')
    source = source.replace('listen 198.51.100.11:80 default_server;',
                            'listen 127.0.0.1:{} default_server;'.format(NGINX_HTTP))
    source = source.replace('listen 443 ssl',
                            'listen 127.0.0.1:{} ssl'.format(NGINX_HTTPS))
    source = source.replace('worker_processes auto;', 'worker_processes 1;')
    # Insert a disposable Nginx rate-limit zone, never modify source candidate.
    require(source.count('server_tokens off;') == 1,
            'Unrecognized Nginx HTTP configuration; refusing rate-limit injection')
    source = source.replace('server_tokens off;',
                            'server_tokens off;\n'
                            '    limit_req_zone $binary_remote_addr '
                            'zone={}:1m rate=1r/m;'.format(F2B_ZONE))
    # Exercise this exact-path probe on one in-scope HTTPS vhost only.
    marker = 'server_name research.example.test;'
    require(source.count(marker) == 1, 'Missing or duplicated ISIP HTTPS vhost')
    probe = ('\n        location = ' + F2B_PROBE + ' {\n'
             '            limit_req zone=' + F2B_ZONE + ';\n'
             '            limit_req_status 429;\n'
             '            proxy_pass http://127.0.0.1:18924;\n'
             '            proxy_set_header Host $host;\n'
             '            proxy_set_header X-Forwarded-For $remote_addr;\n'
             '            proxy_set_header X-Real-IP $remote_addr;\n'
             '            proxy_set_header X-Forwarded-Proto https;\n'
             '        }\n')
    source = source.replace(marker, marker + probe)
    source = source.replace(candidate_prefix + '/nginx.pid', str(root / 'nginx.pid'))
    source = source.replace(candidate_prefix + '/nginx-error.log', str(root / 'nginx-error.log'))
    source = source.replace(candidate_prefix + '/nginx-access.log', str(root / 'nginx-access.log'))
    require('198.51.100.11:80' not in source,
            'Original public HTTP address persisted in rehearsal')
    require('listen 443 ssl' not in source,
            'Original public HTTPS listener persisted in rehearsal')
    result = root / 'nginx.conf'
    result.write_text(source)
    return result

# Instrument only the 13 protected vhosts in the disposable Apache tree.
def configure_ip_audit(apache_root, audit_log):
    vhosts = apache_root / 'conf.d/virtualhost.conf'
    require(vhosts.is_file() and not vhosts.is_symlink(),
            'Disposable Apache virtual host file missing')
    source = vhosts.read_text()
    # Apache's log format is declared before the first virtual host.
    log_format = ('LogFormat "%r|%a|%{c}a|%{X-Forwarded-For}i|'
                  '%{X-Real-IP}i" isip_waf_client_audit\n')
    require('isip_waf_client_audit' not in source,
            'Existing Apache config already defines audit format')
    source = log_format + source
    pattern = re.compile(r'(?ms)^(\s*<VirtualHost\s+\*:18443\s*>)(.*?)(^\s*</VirtualHost>)')
    seen = set()
    protected = set(apache.get_hosts())

    def instrument(match):
        body = match.group(2)
        server = re.search(r'(?m)^\s*ServerName\s+(\S+)', body)
        require(server is not None, 'TLS vhost has no ServerName')
        host = server.group(1)
        if host not in protected:
            require(host in EXCLUDED, 'Unexpected disposable Apache TLS vhost: ' + host)
            return match.group(0)
        require(host not in seen, 'Repeated Apache TLS vhost: ' + host)
        seen.add(host)
        # Add an additional custom log to this temporary vhost only.
        directive = '    CustomLog "{}" isip_waf_client_audit\n'.format(audit_log)
        return match.group(1) + body + directive + match.group(3)

    updated, total = pattern.subn(instrument, source)
    require(total == 15 and seen == protected,
            'Apache TLS inventory not safe to instrument: {} / {}'.format(total, len(seen)))
    vhosts.write_text(updated)
    # Validate the instrumented disposable Apache configuration before startup.
    apache.base.run_apache(apache_root, '-t')
    print('[PASS] Disposable Apache client-IP audit enabled for 13 hosts', flush=True)


# Inspect the actual backend access log for forged client identity fields.
def check_ip_audit(audit_log, identifier):
    # Apache may flush its audit log just after the response is received.
    for attempt in range(30):
        if audit_log.exists():
            lines = [line for line in audit_log.read_text(errors='replace').splitlines()
                     if identifier in line]
            if lines:
                require(len(lines) == 1,
                        'Expected exactly one Apache audit entry for ' + identifier)
                fields = lines[0].split('|')
                require(len(fields) == 5,
                        'Malformed Apache client identity audit: ' + lines[0][:250])
                require(FORGED_XFF not in fields[1:] and FORGED_REAL not in fields[1:],
                        'Forged proxy identity reached Apache: ' + lines[0][:250])
                require(fields[2] == '127.0.0.1',
                        'Backend connection source changed: ' + fields[2])
                print('[PASS] {}: forged XFF/X-Real-IP rejected at backend; '
                      'socket peer {}'.format(identifier, fields[2]), flush=True)
                return
        time.sleep(0.1)
    raise RuntimeError('Apache client identity audit entry missing: ' + identifier)


# Verify that backend TCP services are not reachable by the Apache identity.
# This is an isolated ownership-boundary rehearsal, not a production firewall change.
def enforce_backend_boundary(anubis_uid):
    # Refuse to manipulate packet filters unless we are already namespace-isolated.
    namespace = os.readlink('/proc/self/ns/net')
    require(namespace != os.readlink('/proc/1/ns/net'),
            'Refusing backend firewall test in the host network namespace')
    # Use the system's actual Apache account instead of a hardcoded numeric UID.
    worker = pwd.getpwnam('apache')
    require(worker.pw_uid != 0, 'Apache worker identity unexpectedly privileged')
    # Permit only the isolated Anubis UID to initiate backend TLS TCP connections.
    # The rule deliberately denies even a separate root-owned client process.
    require(isinstance(anubis_uid, int) and anubis_uid > 0,
            'Invalid unprivileged Anubis test UID')
    require(anubis_uid != worker.pw_uid,
            'Anubis test identity must differ from Apache identity')
    rule = ['iptables', '-w', '-I', 'OUTPUT', '1', '-o', 'lo',
            '-d', '127.0.0.1', '-p', 'tcp', '--dport',
            str(apache.HTTPS_PORT), '-m', 'owner', '!', '--uid-owner',
            str(anubis_uid), '-j', 'REJECT']
    result = execute(rule)
    require(result.returncode == 0,
            'Cannot install isolated backend boundary: ' + result.stderr[-500:])
    # Prevent Apache itself from reaching Anubis over its experimental TCP port.
    rule_anubis = ['iptables', '-w', '-I', 'OUTPUT', '1', '-o', 'lo',
                   '-d', '127.0.0.1', '-p', 'tcp', '--dport',
                   '18924', '-m', 'owner', '--uid-owner',
                   str(worker.pw_uid), '-j', 'REJECT']
    result = execute(rule_anubis)
    require(result.returncode == 0,
            'Cannot install isolated Anubis boundary: ' + result.stderr[-500:])
    # Ensure packet-filter rules actually exist, not merely that insertion returned 0.
    for expected in (rule, rule_anubis):
        # The first two arguments are iptables and -w; -C replaces -I OUTPUT 1.
        check = expected[:2] + ['-C', 'OUTPUT'] + expected[5:]
        state = execute(check)
        require(state.returncode == 0,
                'Isolated backend firewall rule was not installed: ' + state.stderr[-300:])
    # Prove that a TCP connection cannot be established under the Apache UID.
    probe = ('import socket,sys; '
             's=socket.socket(); s.settimeout(2); '
             's.connect(("127.0.0.1",int(sys.argv[1]))); '
             'print("CONNECTED")')
    def as_apache():
        os.setgroups([])
        os.setgid(worker.pw_gid)
        os.setuid(worker.pw_uid)
    for blocked_port, label in ((apache.HTTPS_PORT, 'Apache TLS backend'),
                                (18924, 'Anubis TCP listener')):
        outcome = subprocess.run([sys.executable, '-c', probe, str(blocked_port)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 universal_newlines=True, timeout=6,
                                 preexec_fn=as_apache)
        require(outcome.returncode != 0 and 'CONNECTED' not in outcome.stdout,
                'Apache identity bypassed firewall to ' + label)
        print('[PASS] Apache identity denied direct TCP access to {}'.format(label),
              flush=True)
    # A separate root-owned connector must also be rejected by this owner ACL.
    # This does not prevent privileged administrators from changing the ACL.
    root_probe = subprocess.run([sys.executable, '-c', probe,
                                 str(apache.HTTPS_PORT)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, timeout=6)
    require(root_probe.returncode != 0 and 'CONNECTED' not in root_probe.stdout,
            'Unexpected root-owned direct Apache backend connection')
    print('[PASS] Separate root-owned connector denied by namespace ACL', flush=True)
    # The legitimate Nginx -> Anubis -> Apache request must still work.
    legitimate = request('research.example.test', 'https', NGINX_HTTPS)
    require(legitimate['status'] == 200,
            'Backend firewall broke legitimate protected HTTPS path: {}'.format(legitimate))
    print('[PASS] Protected HTTPS chain remains reachable after backend firewall rules',
          flush=True)
    print('[PASS] Backend TLS restricted to disposable Anubis UID {}'.format(anubis_uid),
          flush=True)
    print('[LIMITATION] Owner-based TCP ACL tested; systemd DynamicUser and Unix socket pending',
          flush=True)


# Safely execute the private Fail2Ban client against its dedicated socket.
def fail2ban_command(base, operation, timeout=20, check=True):
    result = execute(base + operation, timeout=timeout)
    if check:
        require(result.returncode == 0,
                'Private Fail2Ban {} failed: {}'.format(
                    ' '.join(operation), (result.stdout + result.stderr)[-1500:]))
    return result

# Write the isolated jail, native-Nginx log filter, and exact-port action.
def configure_fail2ban(root, nginx_error_log):
    config = root / 'fail2ban-private'
    config.mkdir(mode=0o700)
    (config / 'filter.d').mkdir(mode=0o700)
    (config / 'action.d').mkdir(mode=0o700)
    socket_file = config / 'fail2ban.sock'
    pid_file = config / 'fail2ban.pid'
    daemon_log = config / 'fail2ban.log'
    # A fresh, isolated log is required; never tail production Nginx logs.
    require(nginx_error_log.parent == root, 'Nginx error log escaped disposable tree')
    (config / 'fail2ban.conf').write_text(
        '[Definition]\nloglevel = INFO\nlogtarget = {}\n'
        'socket = {}\npidfile = {}\ndbfile = None\n'
        'allowipv6 = no\n'.format(daemon_log, socket_file, pid_file))
    # Match only Nginx's real zone-specific rate-limit error record.
    (config / 'filter.d/isip-waf-0006.conf').write_text(
        '[Definition]\n'
        'failregex = ^.*\\blimiting requests, excess: .* by zone '
        '\"{}\", client: <HOST>, server: .*$\n'
        'ignoreregex =\n'.format(F2B_ZONE))
    # The action accepts only Fail2Ban's parsed IP and touches namespace INPUT.
    (config / 'action.d/isip-waf-0006.conf').write_text(
        '[Definition]\n'
        'actionstart =\n'
        'actionstop =\n'
        'actioncheck =\n'
        'actionban = /usr/sbin/iptables -w -I INPUT 1 -s <ip> '
        '-d 127.0.0.1 -p tcp --dport {} -j REJECT\n'
        'actionunban = /usr/sbin/iptables -w -D INPUT -s <ip> '
        '-d 127.0.0.1 -p tcp --dport {} -j REJECT\n'.format(
            NGINX_HTTPS, NGINX_HTTPS))
    (config / 'jail.conf').write_text(
        '[DEFAULT]\nbackend = polling\n'
        'bantime = 600\nfindtime = 600\nmaxretry = 2\n'
        'ignoreself = false\nignoreip =\nusedns = no\n'
        '[{}]\nenabled = true\nfilter = isip-waf-0006\n'
        'logpath = {}\naction = isip-waf-0006\n'.format(
            F2B_JAIL, nginx_error_log))
    base = ['fail2ban-client', '-c', str(config), '-s', str(socket_file),
            '-p', str(pid_file)]
    return base, socket_file, daemon_log

# Send an actual HTTPS request from a dedicated loopback source address.
# Do not treat a denied TCP connection as the same result as a web response.
def source_request(address, path='/'):
    host = 'research.example.test'
    args = ['curl', '--noproxy', '*', '--http1.1',
            '--interface', address,
            '--connect-to', '{}:443:127.0.0.1:{}'.format(host, NGINX_HTTPS),
            '--connect-timeout', '2', '--max-time', '4', '--silent',
            '--show-error', '--output', '/dev/null',
            '--write-out', '%{http_code}', 'https://{}{}'.format(host, path)]
    result = execute(args, timeout=7)
    return result.returncode, result.stdout.strip(), result.stderr.strip()

# Prove a real rate-limit event causes Fail2Ban to enforce and reverse a ban.
def test_fail2ban(root):
    require(os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'),
            'Refusing Fail2Ban firewall testing in the host network namespace')
    require(root.name.startswith('isip-waf-0006-full-'),
            'Unexpected disposable runtime directory')
    nginx_error_log = root / 'nginx-error.log'
    base, socket_file, daemon_log = configure_fail2ban(root, nginx_error_log)
    started = False
    try:
        # Require the attacker and benign addresses to reach the real WAF first.
        for address in (F2B_ATTACKER, F2B_BENIGN):
            code, status, diagnostic_text = source_request(address)
            require(code == 0 and status == '200',
                    'Pre-ban client {} did not reach WAF: {} {} {}'.format(
                        address, code, status, diagnostic_text[-150:]))
        print('[PASS] Two distinct loopback clients reached the protected HTTPS chain',
              flush=True)
        fail2ban_command(base, ['-t'], timeout=20)
        # The daemon uses only its own config, socket, pidfile, jail and log.
        # Mark startup attempted so cleanup can stop a partially started daemon.
        started = True
        fail2ban_command(base, ['start'], timeout=30)
        fail2ban_command(base, ['status', F2B_JAIL])
        print('[PASS] Private Fail2Ban jail started in disposable namespace', flush=True)
        # Two rate-limit excess events from the same actual source IP.
        # The first probe request consumes its rate-limit token.
        first_code, first_status, _ = source_request(F2B_ATTACKER, F2B_PROBE)
        require(first_code == 0, 'Initial Nginx rate-limit probe did not connect')
        for attempt in range(2):
            code, status, _ = source_request(F2B_ATTACKER, F2B_PROBE)
            require(code == 0 and status == '429',
                    'Nginx rate-limit abuse event missing: {}'.format(status))
        # Verify Nginx itself emitted real source-specific rate-limit logs.
        require(nginx_error_log.exists(), 'Disposable Nginx error log missing')
        log_text = nginx_error_log.read_text(errors='replace')
        require(F2B_ZONE in log_text and ('client: ' + F2B_ATTACKER) in log_text,
                'No actual Nginx rate-limit event for attacker')
        print('[PASS] Real Nginx rate-limit errors generated for abusive client',
              flush=True)
        # Wait for Fail2Ban to ingest log and apply the real firewall action.
        banned = False
        for attempt in range(80):
            state = fail2ban_command(base, ['get', F2B_JAIL, 'banip'])
            if F2B_ATTACKER in state.stdout.split():
                banned = True
                break
            time.sleep(0.25)
        if not banned:
            tail = daemon_log.read_text(errors='replace')[-2500:] if daemon_log.exists() else ''
            raise RuntimeError('Nginx events did not trigger Fail2Ban ban: ' + tail)
        print('[PASS] Private Fail2Ban automatically banned attacker', flush=True)
        # Inspect exact firewall rule, not solely Fail2Ban's internal state.
        rule = ['iptables', '-w', '-C', 'INPUT', '-s', F2B_ATTACKER,
                '-d', '127.0.0.1', '-p', 'tcp', '--dport', str(NGINX_HTTPS),
                '-j', 'REJECT']
        require(execute(rule).returncode == 0,
                'Fail2Ban did not install the expected namespace firewall rule')
        # Enforce fresh TCP connections from the blocked address.
        blocked = False
        for attempt in range(20):
            code, status, _ = source_request(F2B_ATTACKER)
            if code != 0 and status in ('', '000'):
                blocked = True
                break
            time.sleep(0.2)
        require(blocked, 'Banned client still established a protected HTTPS request')
        code, status, diagnostic_text = source_request(F2B_BENIGN)
        require(code == 0 and status == '200',
                'Fail2Ban blocked benign client: {} {} {}'.format(
                    code, status, diagnostic_text[-150:]))
        print('[PASS] Banned client denied TCP; benign client still reaches WAF',
              flush=True)
        # Remove only the private jail's specific IP ban and verify recovery.
        fail2ban_command(base, ['set', F2B_JAIL, 'unbanip', F2B_ATTACKER])
        require(execute(rule).returncode != 0,
                'Fail2Ban unban left namespace firewall rule in place')
        restored = False
        for attempt in range(20):
            code, status, _ = source_request(F2B_ATTACKER)
            if code == 0 and status == '200':
                restored = True
                break
            time.sleep(0.2)
        require(restored, 'Unban did not restore attacker client connectivity')
        print('[PASS] Fail2Ban unban removed rule and restored HTTPS', flush=True)
    finally:
        # Stop only the unique private daemon, never use systemctl.
        if started and socket_file.exists():
            stopped = fail2ban_command(base, ['stop'], timeout=30, check=False)
            require(stopped.returncode == 0,
                    'Private Fail2Ban daemon could not be stopped: {}'.format(
                        (stopped.stdout + stopped.stderr)[-900:]))
        print('[INFO] Private Fail2Ban cleanup complete', flush=True)

# Drop supplementary groups, group identity, and user identity before exec.
# Used only for the disposable Anubis process started in a private namespace.
def as_unprivileged_anubis():
    account = pwd.getpwnam(ANUBIS_TEST_USER)
    require(account.pw_uid not in (0, pwd.getpwnam('apache').pw_uid),
            'Disposable Anubis account must be distinct and non-root')
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)

# Prove the spawned Anubis process is actually running as intended.
def check_anubis_identity(process, expected_uid):
    require(process.poll() is None, 'Anubis exited before identity verification')
    status = Path('/proc/{}/status'.format(process.pid)).read_text()
    line = next((item for item in status.splitlines() if item.startswith('Uid:')), '')
    fields = line.split()
    require(len(fields) == 5, 'Cannot inspect Anubis runtime UIDs')
    uids = [int(item) for item in fields[1:]]
    require(uids == [expected_uid] * 4,
            'Anubis did not drop real/effective/saved/fs UIDs: {}'.format(uids))
    print('[PASS] Real Anubis runs unprivileged as {} (UID {})'.format(
        ANUBIS_TEST_USER, expected_uid), flush=True)

# Launch a process with its own session so cleanup touches only its children.
def launch(arguments, logpath, unprivileged=False):
    logfile = logpath.open('wb')
    try:
        process = subprocess.Popen(arguments, stdout=logfile,
                                   stderr=subprocess.STDOUT, start_new_session=True,
                                   preexec_fn=(as_unprivileged_anubis
                                               if unprivileged else None))
    finally:
        logfile.close()
    return process

# Stop only processes created by this test; never call systemctl or pkill.
def stop(process):
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except ProcessLookupError:
        pass
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)

# Print the tail of logs if a startup or acceptance check fails.
def diagnostic(log):
    if log.exists():
        print('[INFO] {}\n{}'.format(log.name, log.read_text(errors='replace')[-3000:]),
              flush=True)

# Wait for a test-only listener and refuse early process termination.
def wait_for(process, port):
    for _ in range(100):
        require(process.poll() is None,
                'Disposable process exited before listener {} opened'.format(port))
        if apache.port_in_use(port):
            return
        time.sleep(0.1)
    raise RuntimeError('Disposable listener {} did not start'.format(port))

# Request a host and protocol using correct Host and TLS SNI without public DNS.
def request(host, scheme, endpoint, path='/', extra_headers=None):
    original = 443 if scheme == 'https' else 80
    args = [
        'curl', '--noproxy', '*', '--http1.1',
        '--connect-to', '{}:{}:127.0.0.1:{}'.format(host, original, endpoint),
        '--connect-timeout', '4', '--max-time', '12',
        '--silent', '--show-error', '--dump-header', '-',
        '--output', '/dev/null', '--write-out', '\nISIP_CURL_STATUS:%{http_code}\n',
        '{}://{}{}'.format(scheme, host, path),
    ]
    # Supply hostile headers only for explicitly requested audit probes.
    if extra_headers:
        for name, value in extra_headers.items():
            require(name in ('X-Forwarded-For', 'X-Real-IP', 'Forwarded'),
                    'Unexpected diagnostic request header')
            require('\r' not in value and '\n' not in value,
                    'Invalid diagnostic request header')
            args.extend(['--header', '{}: {}'.format(name, value)])
    output = execute(args, timeout=15)
    require(output.returncode == 0,
            '{}://{} curl={} {}'.format(scheme, host, output.returncode,
                                       output.stderr.strip()[-300:]))
    statuses = re.findall(r'(?m)^ISIP_CURL_STATUS:(\d{3})$', output.stdout)
    require(len(statuses) == 1 and statuses[0] != '000',
            'Missing HTTP response for {}://{}'.format(scheme, host))
    headers = re.split(r'\r?\n\r?\n', output.stdout.split('ISIP_CURL_STATUS:')[0])
    response = next((chunk for chunk in reversed(headers)
                     if chunk.lstrip().startswith('HTTP/')), '')
    locations = re.findall(r'(?im)^location:\s*(.+?)\s*$', response)
    challenges = re.findall(r'(?im)^www-authenticate:\s*(.+?)\s*$', response)
    return {'status': int(statuses[0]),
            'location': locations[0].strip() if locations else None,
            'auth_challenge': bool(challenges)}

# Require response properties that must survive the proxy chain.
def equivalent(direct, proxied, label):
    require(direct == proxied,
            '{} direct={} proxied={}'.format(label, direct, proxied))

# Run the isolated three-service acceptance using only a private namespace.
def child(parent_namespace):
    require(os.geteuid() == 0, 'Root required for isolated service identities')
    current = os.readlink('/proc/self/ns/net')
    require(current != parent_namespace and current != os.readlink('/proc/1/ns/net'),
            'Refusing to start services in the original host network namespace')
    result = execute(['ip', 'link', 'set', 'lo', 'up'])
    require(result.returncode == 0, 'Cannot enable isolated loopback: ' + result.stderr)
    source, hosts = validate_inputs()
    with tempfile.TemporaryDirectory(prefix='isip-waf-0006-full-') as temporary:
        root = Path(temporary)
        # Allow disposable non-root Apache workers to traverse the parent directory.
        root.chmod(0o711)
        # Create the backend root before invoking the existing preparation helper.
        (root / 'apache').mkdir()
        nginx_config = build_nginx(root, source)
        apache.prepare(root / 'apache')
        audit_log = root / 'apache-client-ip-audit.log'
        configure_ip_audit(root / 'apache', audit_log)
        policy = root / 'allow-only.yaml'
        # Test real DENY and CHALLENGE before the catchall ALLOW action.
        # These rules exist only in the disposable namespace workspace.
        policy.write_text(
            'bots:\n'
            '  - name: security-rehearsal-deny\n'
            '    path_regex: "^' + DENY_PROBE + '$"\n'
            '    action: DENY\n'
            '  - name: security-rehearsal-challenge\n'
            '    path_regex: "^' + CHALLENGE_PROBE + '$"\n'
            '    action: CHALLENGE\n'
            '    challenge:\n'
            '      algorithm: fast\n'
            '      difficulty: 2\n'
            '  - name: isolated-routing-test\n'
            '    path_regex: ".*"\n'
            '    action: ALLOW\n'
            'status_codes:\n'
            '  DENY: 403\n'
            '  CHALLENGE: 429\n'
        )
        # Require a dedicated non-root identity, disjoint from Apache.
        account = pwd.getpwnam(ANUBIS_TEST_USER)
        require(account.pw_uid not in (0, pwd.getpwnam('apache').pw_uid),
                'Unsafe Anubis test account')
        # Anubis needs read access to this disposable policy, not write access.
        policy.chmod(0o644)
        logs = [root / name for name in ('apache.log', 'anubis.log', 'nginx.log')]
        processes = []
        report = []
        try:
            result = execute(['nginx', '-t', '-c', str(nginx_config), '-p', str(root) + '/'])
            require(result.returncode == 0, 'Nginx candidate-derived syntax: ' + result.stderr)
            print('[PASS] Candidate-derived isolated Nginx syntax', flush=True)
            processes.append(launch(['/usr/sbin/httpd', '-d', str(root / 'apache'),
                                     '-f', str(root / 'apache/conf/httpd.conf'),
                                     '-DFOREGROUND'], logs[0]))
            apache.wait_for_start(processes[-1])
            print('[PASS] Disposable Apache TLS backend', flush=True)
            processes.append(launch(['/usr/bin/anubis',
                                     '-bind', '127.0.0.1:18924',
                                     '-metrics-bind', '127.0.0.1:19090',
                                     '-target', 'https://127.0.0.1:18443',
                                     '-target-sni', 'auto',
                                     '-target-insecure-skip-verify=false',
                                     '-policy-fname', str(policy),
                                     '-use-remote-address'], logs[1], unprivileged=True))
            wait_for(processes[-1], 18924)
            check_anubis_identity(processes[-1], account.pw_uid)
            print('[PASS] Real Anubis backend TLS verification enabled', flush=True)
            processes.append(launch(['nginx', '-c', str(nginx_config),
                                     '-p', str(root) + '/', '-g', 'daemon off;'], logs[2]))
            wait_for(processes[-1], NGINX_HTTP)
            wait_for(processes[-1], NGINX_HTTPS)
            print('[PASS] Real candidate-derived Nginx frontend started', flush=True)
            for host in hosts:
                for scheme, backend_port, frontend_port in (
                    ('http', apache.HTTP_PORT, NGINX_HTTP),
                    ('https', apache.HTTPS_PORT, NGINX_HTTPS),
                ):
                    direct = request(host, scheme, backend_port)
                    proxied = request(host, scheme, frontend_port)
                    equivalent(direct, proxied, '{}://{}'.format(scheme, host))
                    report.append({'hostname': host, 'scheme': scheme,
                                   'direct': direct, 'through_waf': proxied})
                    print('[PASS] {}://{} HTTP {} location={} auth={}'.format(
                        scheme, host, proxied['status'], proxied['location'],
                        proxied['auth_challenge']), flush=True)
            require(len(report) == 26, 'Expected all 26 hostname/protocol requests')
            print('[PASS] 26/26 isolated full-chain vs Apache response comparisons', flush=True)
            # Require real Anubis to enforce both negative actions on HTTPS.
            # Probe the existing candidate-derived Nginx route, not an alternate proxy.
            probe_host = 'research.example.test'
            for probe_path, expected_status, label in (
                (DENY_PROBE, 403, 'DENY'),
                (CHALLENGE_PROBE, 429, 'CHALLENGE'),
            ):
                # Confirm that direct Apache does not generate the test policy status.
                direct_probe = request(probe_host, 'https', apache.HTTPS_PORT,
                                       path=probe_path)
                require(direct_probe['status'] != expected_status,
                        'Probe path collides with existing Apache HTTP {}'.format(expected_status))
                # Send the same request through real Nginx and real Anubis.
                protected_probe = request(probe_host, 'https', NGINX_HTTPS,
                                          path=probe_path)
                require(protected_probe['status'] == expected_status,
                        '{} not enforced by full chain: {}'.format(label, protected_probe))
                print('[PASS] Anubis {} enforced via real Nginx (HTTP {})'.format(
                    label, expected_status), flush=True)
            # Confirm the candidate's actual Nginx proxy sanitizes forged headers.
            # The disposable Apache TLS vhost log records backend-observed values.
            hostile_headers = {
                'X-Forwarded-For': FORGED_XFF,
                'X-Real-IP': FORGED_REAL,
                'Forwarded': 'for=' + FORGED_XFF,
            }
            for scheme, frontend in (('http', NGINX_HTTP),
                                     ('https', NGINX_HTTPS)):
                marker = '{}-{}'.format('plain' if scheme == 'http' else 'tls',
                                        os.getpid())
                probe = IP_PROBE + '?audit=' + marker
                request('research.example.test', scheme, frontend, path=probe,
                        extra_headers=hostile_headers)
                if scheme == 'https':
                    check_ip_audit(audit_log, marker)
                else:
                    # HTTP requests may land in a redirect-only vhost, where
                    # our TLS-only Apache audit is not installed.
                    print('[INFO] HTTP header probe sent; HTTPS backend audit is authoritative',
                          flush=True)
            print('[PASS] Candidate-derived HTTPS chain rejects forged client-IP headers',
                  flush=True)
            # Enforce disposable owner-based firewall rules after baseline requests.
            # Never mutate the host's firewall or persistent rules.
            enforce_backend_boundary(account.pw_uid)
            # Exercise real Nginx log ingestion and automatic Fail2Ban enforcement.
            test_fail2ban(root)
            print('[LIMITATION] Browser challenge completion and production policy untested', flush=True)
            print('[LIMITATION] systemd DynamicUser, Unix-socket routing and production Fail2Ban jail untested', flush=True)
            print('[LIMITATION] No public listener handoff or production firewall test', flush=True)
            print('[LIMITATION] Does not prove all application paths or HTTP body equivalence', flush=True)
        except Exception:
            for log in logs:
                diagnostic(log)
            raise
        finally:
            for process in reversed(processes):
                stop(process)
            print('[INFO] All disposable process groups stopped', flush=True)
    return 0

# Run the private namespace subprocess and verify the production Apache PID.
def parent():
    require(os.geteuid() == 0, 'Run with sudo; do not start in an unprivileged network namespace')
    source, hosts = validate_inputs()
    require(len(hosts) == 13, 'Hostname scope incomplete')
    for tool in TOOLS:
        require(shutil.which(tool) is not None, 'Required command missing: {}'.format(tool))
    namespace = os.readlink('/proc/self/ns/net')
    before_f2b = execute(['systemctl', 'show', '-p', 'MainPID', '--value', 'fail2ban.service'])
    require(before_f2b.returncode == 0 and before_f2b.stdout.strip().isdigit()
            and int(before_f2b.stdout.strip()) > 0,
            'Production Fail2Ban PID unavailable')
    before = execute(['systemctl', 'show', '-p', 'MainPID', '--value', 'httpd.service'])
    require(before.returncode == 0 and before.stdout.strip().isdigit()
            and int(before.stdout.strip()) > 0,
            'Production Apache PID unavailable')
    print('[INFO] Production Apache MainPID {}'.format(before.stdout.strip()), flush=True)
    cmd = ['unshare', '--net', '--', sys.executable, str(Path(__file__).resolve()),
           '--namespace-child', '--parent-namespace', namespace]
    result = subprocess.run(cmd, timeout=180)
    after = execute(['systemctl', 'show', '-p', 'MainPID', '--value', 'httpd.service'])
    require(after.returncode == 0 and before.stdout == after.stdout,
            'Production Apache PID changed during rehearsal')
    after_f2b = execute(['systemctl', 'show', '-p', 'MainPID', '--value', 'fail2ban.service'])
    require(after_f2b.returncode == 0 and before_f2b.stdout == after_f2b.stdout,
            'Production Fail2Ban PID changed during rehearsal')
    print('[PASS] Production Fail2Ban MainPID unchanged', flush=True)
    print('[PASS] Production Apache MainPID unchanged', flush=True)
    require(result.returncode == 0, 'Isolated acceptance failed: exit {}'.format(result.returncode))
    print('[PASS] Candidate 0006 isolated full-chain rehearsal completed', flush=True)
    return 0

# Dispatch explicitly and do not silently drop isolation.
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--namespace-child', action='store_true')
    parser.add_argument('--parent-namespace', default='')
    args = parser.parse_args()
    if args.namespace_child:
        require(bool(args.parent_namespace), 'Missing original namespace identity')
        return child(args.parent_namespace)
    return parent()

# Invoke the requested mode and report any error clearly.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr, flush=True)
        sys.exit(1)

# end of file
