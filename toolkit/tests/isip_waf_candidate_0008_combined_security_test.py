#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_candidate_0008_combined_security_test.py
#
# purpose: Test real DynamicUser Unix Anubis and Apache TLS through private-network Nginx + Fail2Ban.
#
# safety: Requires explicit sudo. Creates one uniquely named transient unit.
#         Does not edit existing units, accounts, firewall, or production files.
#         Stops only the unit created by this invocation.
#
# revision history:
# 20261113 (NE): isolated Nginx/Fail2Ban enforcement on the actual DynamicUser Unix/Apache TLS chain.
# 20261113 (NE): accept inherited candidate-0006 runtime paths in disposable Nginx copy.
# 20261113 (NE): add unchanged staged Nginx directives and verified Apache TLS backend.
# 20261113 (NE): supply trusted client-IP header in direct nginx-UID probe; verify proxy overwrites untrusted header.
# 20261113 (NE): use short dynamic username and capture failed transient-unit diagnostics.
# 20261113 (NE): add candidate-0008 derived 13-host Nginx HTTPS-to-DynamicUser socket rehearsal.
# 20261106 (NE): initial real Anubis DynamicUser socket permission test.
#
# Import the standard Python libraries.
import errno
import argparse
import signal
import grp
import json
import os
import pwd
import re
import ssl
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

# Reuse the previously tested real Apache TLS backend preparation helper.
import isip_waf_apache_backend_live_test as apache

# Define the expected service identities and socket mode.
ALLOWED_USER = 'nginx'
DENIED_USER = 'apache'
SOCKET_MODE = 0o660
# Use a distinct response marker from the disposable backend.
MARKER = b''
PROBE_HOST = 'www.publisher.example.test'
F2B_ZONE = 'isip_waf_0008_test_zone'
F2B_JAIL = 'isip-waf-0008-private'
ATTACKER = '127.0.0.2'
BENIGN = '127.0.0.3'
FORGED = '203.0.113.77'

# Locate the source candidate without relying on the shell working directory.
ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / 'staging/production-cutover/frontend-candidate-0008'
SOLD = {'retired.example.test', 'www.retired.example.test'}

# Run a bounded external command without using a shell.
def command(args, timeout=10):
    # Capture output for precise error reporting.
    return subprocess.run(args, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, universal_newlines=True,
                          timeout=timeout)

# Query a property on the uniquely named transient unit.
def unit_property(unit, name):
    # Ask systemd for the requested read-only property.
    result = command(['systemctl', 'show', unit, '--property=' + name,
                      '--value', '--no-pager'])
    # Refuse to infer success from a failed inspection.
    if result.returncode != 0:
        # Raise a clear diagnostic.
        raise RuntimeError('Cannot read {}: {}'.format(name, result.stdout.strip()))
    # Return the property value.
    return result.stdout.strip()

# Attempt an HTTP request as a real, non-root service identity.
def probe_as(account, path):
    # Create a parent-child result pipe.
    read_fd, write_fd = os.pipe()
    # Fork before dropping credentials.
    pid = os.fork()
    # Perform this branch only inside the credential-switched child.
    if pid == 0:
        # Close the unused pipe endpoint.
        os.close(read_fd)
        # Default to a failure unless a complete HTTP response is verified.
        result = {'uid': None, 'ok': False, 'errno': None}
        # Ensure the child always reports the outcome.
        try:
            # Clear inherited supplementary groups.
            os.setgroups([])
            # Adopt the user's primary group.
            os.setgid(account.pw_gid)
            # Permanently drop the child's root UID.
            os.setuid(account.pw_uid)
            # Record the identity actually used by this connection.
            result['uid'] = os.geteuid()
            # Open an HTTP connection through the Unix socket.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                # Bound network activity.
                client.settimeout(3)
                # Connect to the restricted socket.
                client.connect(path)
                # Request the disposable backend's marker.
                # Emulate the trusted header supplied by Nginx at the socket boundary.
                # Do not disable Anubis's real-client-IP enforcement for this test.
                client.sendall(
                    ('GET / HTTP/1.1\r\n'
                     'Host: ' + PROBE_HOST + '\r\n'
                     'X-Real-IP: 127.0.0.1\r\n'
                     'X-Forwarded-For: 127.0.0.1\r\n'
                     'Connection: close\r\n\r\n').encode('ascii')
                )
                # Accumulate a bounded response.
                response = b''
                # Read until EOF or the size limit.
                while len(response) < 65536:
                    # Read another response fragment.
                    chunk = client.recv(4096)
                    # Stop at normal connection close.
                    if not chunk:
                        # Exit the receive loop.
                        break
                    # Keep the received bytes.
                    response += chunk
                # Require a successful HTTP response and correct backend data.
                result['ok'] = (b' 200 ' in response.split(b'\r\n', 1)[0]
                                and len(response) > 25)
                # Preserve non-success responses for diagnostics.
                result['status'] = response.split(b'\r\n', 1)[0].decode('ascii', 'replace')
        # Report permission denials and other operating-system errors.
        except OSError as error:
            # Retain the numeric reason for the result.
            result['errno'] = error.errno
            # Retain a bounded diagnostic message.
            result['error'] = str(error)[:300]
        # Always deliver one JSON result before the child exits.
        finally:
            # Serialize the result into the pipe.
            os.write(write_fd, json.dumps(result).encode('utf-8'))
            # Close the report endpoint.
            os.close(write_fd)
            # Prevent inherited cleanup handlers from running in the child.
            os._exit(0)
    # Close the unused pipe endpoint in the parent.
    os.close(write_fd)
    # Read the small structured outcome.
    message = b''
    # Continue until the child closes its pipe.
    while True:
        # Receive the next report fragment.
        chunk = os.read(read_fd, 4096)
        # Stop on EOF.
        if not chunk:
            # Exit the read loop.
            break
        # Preserve the report fragment.
        message += chunk
    # Close the parent pipe.
    os.close(read_fd)
    # Reap the forked process.
    _, status = os.waitpid(pid, 0)
    # Refuse an incomplete or abnormal probe.
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0 or not message:
        # Fail explicitly rather than claiming a permission result.
        raise RuntimeError('Probe failed for ' + account.pw_name)
    # Decode and return the child result.
    return json.loads(message.decode('utf-8'))

# Verify the exact candidate contract before any transient service is started.
def candidate_hosts():
    # Require the candidate verifier installed by Patch 11.
    helper = ROOT / 'scripts' / 'isip_waf_socket_stage.py'
    if not helper.is_file() or helper.is_symlink():
        raise RuntimeError('Patch 11 socket verification helper is missing')
    # Require a successful independent SHA-256 and fail-closed manifest check.
    verified = command([sys.executable, str(helper), 'verify',
                        'frontend-candidate-0008'], 12)
    if verified.returncode != 0:
        raise RuntimeError('Candidate 0008 verification failed: ' + verified.stdout[-1200:])
    # Read the actual draft's named HTTPS routes.
    config = (CANDIDATE / 'nginx' / 'nginx.conf').read_text()
    names = re.findall(r'(?m)^\s*server_name\s+([^;]+);', config)
    hosts = [host for group in names for host in group.split() if host != '_']
    # Assert the reviewed 13-host routing contract and exact Unix target count.
    expected_proxy = 'proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;'
    if len(hosts) != 13 or len(set(hosts)) != 13 or SOLD.intersection(hosts):
        raise RuntimeError('Candidate 0008 HTTPS scope is not exactly 13 distinct protected hosts')
    if config.count(expected_proxy) != 13:
        raise RuntimeError('Candidate 0008 does not contain exactly 13 Unix proxy routes')
    print('[PASS] Candidate 0008 integrity and 13 protected socket routes verified')
    return hosts

# Drop credentials permanently for test-only Nginx workers.
def nginx_identity():
    # Clear all supplementary groups inherited from the privileged controller.
    os.setgroups([])
    # Use the exact real Nginx primary group.
    user = pwd.getpwnam('nginx')
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)

# Parse response properties without relying on response-body equivalence.
def response_properties(data):
    # Extract the status line and HTTP headers.
    headers = data.split(b'\r\n\r\n', 1)[0]
    lines = headers.split(b'\r\n')
    if not lines or not lines[0].startswith(b'HTTP/'):
        raise RuntimeError('Invalid HTTP response: ' + repr(data[:120]))
    parts = lines[0].split()
    if len(parts) < 2 or not parts[1].isdigit():
        raise RuntimeError('Missing HTTP response status')
    status_code = int(parts[1])
    # Record redirect and auth behavior, ignoring irrelevant headers.
    fields = {}
    for line in lines[1:]:
        if b':' in line:
            key, value = line.split(b':', 1)
            fields[key.strip().lower()] = value.strip()
    return (status_code, fields.get(b'location'), b'www-authenticate' in fields)

# Send one HTTPS request through the disposable frontend or Apache backend.
def tls_probe(port, host, trusted):
    # Verify the real Apache backend's certificate using the OS trust roots.
    context = ssl.create_default_context() if trusted else ssl._create_unverified_context()
    with socket.create_connection(('127.0.0.1', port), timeout=6) as plain:
        with context.wrap_socket(plain, server_hostname=host) as client:
            client.settimeout(6)
            # Ask for the production-equivalent root path.
            request = ('GET / HTTP/1.1\r\n'
                       'Host: ' + host + '\r\n'
                       'X-Real-IP: 198.51.100.99\r\n'
                       'X-Forwarded-For: 198.51.100.99\r\n'
                       'Connection: close\r\n\r\n')
            client.sendall(request.encode('ascii'))
            response = b''
            while len(response) < 131072:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response += chunk
    return response_properties(response)

# Exercise real Nginx HTTPS -> real transient DynamicUser Anubis -> local backend.
def check_nginx_https(hosts, path, allowed, work, baseline):
    # Require installed system Nginx and OpenSSL tooling.
    if not shutil.which('nginx') or not shutil.which('openssl'):
        raise RuntimeError('nginx and openssl are required for the HTTPS integration test')
    # Put all generated Nginx files outside canonical system directories.
    directory = Path(work) / 'nginx'
    directory.mkdir(mode=0o750)
    os.chown(str(directory), allowed.pw_uid, allowed.pw_gid)
    # Create user-owned temporary paths for an unprivileged Nginx master.
    for item in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
        target = directory / item
        target.mkdir(mode=0o700)
        os.chown(str(target), allowed.pw_uid, allowed.pw_gid)
    # Generate an untrusted ephemeral certificate only for private HTTPS.
    cert = directory / 'test.crt'
    key = directory / 'test.key'
    result = command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                      '-nodes', '-days', '1', '-subj', '/CN=localhost',
                      '-keyout', str(key), '-out', str(cert)], 15)
    if result.returncode != 0:
        raise RuntimeError('Disposable HTTPS certificate generation failed: ' + result.stdout[-700:])
    os.chmod(str(cert), 0o644)
    os.chmod(str(key), 0o600)
    os.chown(str(key), allowed.pw_uid, allowed.pw_gid)
    # Use a kernel-selected non-public port; never bind 80 or 443.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
        reserved.bind(('127.0.0.1', 0))
        port = reserved.getsockname()[1]
    # Allocate a second isolated port for the HTTP frontend.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved_http:
        reserved_http.bind(('127.0.0.1', 0))
        http_port = reserved_http.getsockname()[1]
    # Read the unchanged candidate-0008 frontend source.
    source = (CANDIDATE / 'nginx' / 'nginx.conf').read_text()
    content = source
    # Limit test-only Nginx workers to one to avoid host-wide process load.
    if content.count('worker_processes auto;') != 1:
        raise RuntimeError('Unexpected candidate Nginx worker configuration')
    content = content.replace('worker_processes auto;', 'worker_processes 1;')
    # Refuse an unexpected public HTTP listener shape.
    old_http = 'listen 198.51.100.11:80 default_server;'
    if content.count(old_http) != 1:
        raise RuntimeError('Candidate public HTTP listener changed unexpectedly')
    content = content.replace(old_http, 'listen 127.0.0.1:{} default_server;'.format(http_port))
    # Require precisely fourteen SSL listeners: thirteen hosts and one default.
    if content.count('listen 443 ssl;') != len(hosts):
        raise RuntimeError('Candidate named TLS listener count changed')
    if content.count('listen 443 ssl default_server;') != 1:
        raise RuntimeError('Candidate default TLS listener changed')
    content = content.replace('listen 443 ssl;', 'listen 127.0.0.1:{} ssl;'.format(port))
    content = content.replace('listen 443 ssl default_server;',
                              'listen 127.0.0.1:{} ssl default_server;'.format(port))
    # Rewrite only the test-owned socket endpoint to the uniquely named transient unit.
    old_socket = 'proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;'
    new_socket = 'proxy_pass http://unix:{}:;'.format(path)
    if content.count(old_socket) != len(hosts):
        raise RuntimeError('Unexpected candidate Unix socket proxy count')
    content = content.replace(old_socket, new_socket)
    # Apply test-only rate limits to the specific HTTPS host used in abuse probes.
    anchor = content.index('server_name research.example.test;')
    position = content.index(new_socket, anchor)
    content = (content[:position] +
               'limit_req zone=' + F2B_ZONE + ' burst=1 nodelay;\n            ' +
               content[position:])

    # Replace production certificate paths only in this disposable Nginx copy.
    count_certs = len(re.findall(r'(?m)^\s*ssl_certificate\s+[^;]+;', content))
    count_keys = len(re.findall(r'(?m)^\s*ssl_certificate_key\s+[^;]+;', content))
    if count_certs != len(hosts) or count_keys != len(hosts):
        raise RuntimeError('Unexpected certificate directive count')
    content = re.sub(r'(?m)^(\s*ssl_certificate\s+)[^;]+;',
                     lambda match: match.group(1) + str(cert) + ';', content)
    content = re.sub(r'(?m)^(\s*ssl_certificate_key\s+)[^;]+;',
                     lambda match: match.group(1) + str(key) + ';', content)
    # Keep default HTTP proxying on the validated Apache private HTTP listener.
    if content.count('proxy_pass http://127.0.0.1:18081;') != 1:
        raise RuntimeError('Candidate HTTP backend target changed')
    # Recognize the three precise runtime directives inherited from candidate 0006.
    # Candidate 0008 retains these original absolute paths despite its new directory.
    # Permit only the original candidate 0006 or corrected candidate 0008 base path.
    allowed_roots = (
        ROOT / 'staging/production-cutover/frontend-candidate-0006',
        CANDIDATE,
    )
    # Rewrite ONLY these three directives in the disposable Nginx config.
    for directive, old_name, new_path, suffix in (
        ('pid', 'nginx.pid', directory / 'nginx.pid', ''),
        ('error_log', 'nginx-error.log', directory / 'error.log', ' warn'),
        ('access_log', 'nginx-access.log', directory / 'access.log', ''),
    ):
        # Match complete directives rather than replacing arbitrary path substrings.
        expression = r'(?m)^(\s*' + directive + r'\s+)([^;]+);'
        matches = list(re.finditer(expression, content))
        if len(matches) != 1:
            raise RuntimeError('Candidate runtime directive changed: ' + directive)
        # Reject unapproved paths or changes to expected log severity.
        original_value = matches[0].group(2).strip()
        allowed_values = {str(root / old_name) + suffix for root in allowed_roots}
        if original_value not in allowed_values:
            raise RuntimeError('Candidate runtime path changed: ' + old_name)
        # Confine the replacement to the matched configuration directive.
        content, count = re.subn(
            expression,
            lambda match: match.group(1) + str(new_path) + suffix + ';',
            content,
            count=1,
        )
        if count != 1:
            raise RuntimeError('Failed to privatize runtime directive: ' + directive)
    # Prove no inherited candidate runtime paths remain in the disposable file.
    for root in allowed_roots:
        for old_name in ('nginx.pid', 'nginx-error.log', 'nginx-access.log'):
            if str(root / old_name) in content:
                raise RuntimeError('Inherited candidate runtime path was not isolated: ' + old_name)
    # Make all Nginx-generated temporary data remain inside the private tree.
    paths = '\n'.join('    {}_temp_path {};'.format(name, directory / name)
                      for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
    if content.count('http {') != 1:
        raise RuntimeError('Cannot install disposable Nginx temp paths')
    content = content.replace('http {', 'http {\n' + paths +\
        '\n    limit_req_zone $binary_remote_addr zone=' + F2B_ZONE + ':1m rate=1r/s;' +\
        '\n    limit_req_status 429;\n    limit_req_log_level error;', 1)
    # Disallow accidental public listener directives anywhere in generated config.
    listeners = re.findall(r'(?m)^\s*listen\s+([^;]+);', content)
    if len(listeners) != len(hosts) + 2 or any(not item.startswith('127.0.0.1:') for item in listeners):
        raise RuntimeError('Non-private Nginx listener detected')
    # Require client IP sanitization to survive the candidate transformation.
    if (content.count('proxy_set_header X-Real-IP $remote_addr;') < len(hosts) or
            content.count('proxy_set_header X-Forwarded-For $remote_addr;') < len(hosts)):
        raise RuntimeError('Candidate Nginx does not sanitize client-IP headers')
    config = directory / 'nginx.conf'
    config.write_text(content)
    os.chmod(str(config), 0o644)
    # Validate Nginx syntax under the same unprivileged identity used to run it.
    launch = ['nginx', '-p', str(directory) + '/', '-c', str(config)]
    # Use a one-shot Nginx process for dry-run validation.
    check = subprocess.run(launch + ['-t'], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True,
                           preexec_fn=nginx_identity, timeout=12)
    if check.returncode != 0:
        raise RuntimeError('Disposable Nginx -t failed: ' + check.stdout[-1200:])
    print('[PASS] Staged candidate 0008 Nginx directives validated with private listeners')
    # Maintain a handle only to this newly created process.
    # Firewall tools may execute ONLY from this verified child network namespace.
    ensure_private_namespace()
    log = (directory / 'nginx-process.log').open('w')
    process = None
    try:
        process = subprocess.Popen(launch + ['-g', 'daemon off;'],
                                   stdout=log, stderr=subprocess.STDOUT,
                                   preexec_fn=nginx_identity, start_new_session=True)
        # Require the real frontend to become reachable within a fixed time.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError('Test Nginx exited with status {}'.format(process.returncode))
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.4):
                    break
            except OSError:
                time.sleep(0.15)
        else:
            raise RuntimeError('Disposable HTTPS listener failed to start')
        # Compare every hostname against the same disposable Apache TLS backend.
        for host in hosts:
            expected = baseline[host]
            forwarded = tls_probe(port, host, False)
            actual = [forwarded[0], forwarded[1].decode('latin1') if forwarded[1] is not None else None, forwarded[2]]
            if expected != actual:
                raise RuntimeError('HTTP behavior mismatch for {}: Apache={} full-chain={}'.format(
                    host, expected, forwarded))
            print('[PASS] HTTPS {} -> DynamicUser Unix Anubis -> Apache TLS status={}'.format(
                host, forwarded[0]))
        print('[PASS] 13/13 verified Apache TLS response comparisons', flush=True)
        # Enforce real source-specific Nginx abuse bans against THIS HTTPS frontend.
        check_fail2ban(directory, port, directory / 'error.log')
    finally:
        # Stop only the test-owned Nginx process group, even on failure.
        if process is not None and process.poll() is None:
            os.killpg(process.pid, 15)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, 9)
                process.wait(timeout=5)
        log.close()
        print('[INFO] Disposable Nginx stopped')


# Never execute firewall operations until both initial and system namespaces differ.
def ensure_private_namespace():
    # Determine the current network namespace identity.
    here = os.readlink('/proc/self/ns/net')
    # Determine the host-init network namespace identity.
    init = os.readlink('/proc/1/ns/net')
    # Require parent-provided original host namespace too.
    parent = os.environ.get('ISIP_WAF_TEST_PARENT_NETNS', '')
    # Fail closed without explicit isolation.
    if not parent or here in (init, parent):
        raise RuntimeError('Refusing firewall operation outside verified private namespace')

# Issue a real HTTPS request with a kernel-selected source loopback address.
def request_from(port, source):
    # Maintain SNI and a valid hostname for candidate 0008.
    args = ['curl', '--noproxy', '*', '--http1.1', '-k', '--interface', source,
            '--connect-to', 'research.example.test:443:127.0.0.1:' + str(port),
            '--connect-timeout', '2', '--max-time', '5', '--silent', '--show-error',
            '--output', '/dev/null', '--write-out', '%{http_code}',
            '-H', 'X-Real-IP: ' + FORGED,
            '-H', 'X-Forwarded-For: ' + FORGED,
            'https://research.example.test/']
    # Capture both the process result and HTTP status independently.
    result = command(args, timeout=8)
    # Return failure codes without interpreting the body.
    return result.returncode, result.stdout.strip()[-3:]

# Prove a private jail bans a true malicious source but not a forged header.
def check_fail2ban(directory, port, error_log):
    # Check again immediately before writing any firewall-affecting action.
    ensure_private_namespace()
    # Create an isolated daemon configuration, socket, logs, and action files.
    jail = directory / 'private-fail2ban'
    jail.mkdir(mode=0o700)
    (jail / 'filter.d').mkdir(mode=0o700)
    (jail / 'action.d').mkdir(mode=0o700)
    # Configure a unique nonpersistent daemon instance.
    sock = jail / 'control.sock'
    pid = jail / 'daemon.pid'
    log = jail / 'daemon.log'
    (jail / 'fail2ban.conf').write_text(
        '[Definition]\nloglevel = INFO\nlogtarget = {}\nsocket = {}\npidfile = {}\n'
        'dbfile = None\nallowipv6 = no\n'.format(log, sock, pid))
    # Match only genuine Nginx rate-limit errors from our test zone.
    (jail / 'filter.d' / 'isip-private.conf').write_text(
        '[Definition]\nfailregex = ^.*\\blimiting requests, excess: .* by zone '
        '\"{}\", client: <HOST>, server: .*$\nignoreregex =\n'.format(F2B_ZONE))
    # These commands are reachable only from the isolated namespace.
    (jail / 'action.d' / 'isip-private.conf').write_text(
        '[Definition]\nactionstart =\nactionstop =\nactioncheck =\n'
        'actionban = /usr/sbin/iptables -w -I INPUT 1 -s <ip> '
        '-d 127.0.0.1 -p tcp --dport {} -j REJECT\n'
        'actionunban = /usr/sbin/iptables -w -D INPUT -s <ip> '
        '-d 127.0.0.1 -p tcp --dport {} -j REJECT\n'.format(port, port))
    # Point exclusively to the disposable Nginx error log.
    (jail / 'jail.conf').write_text(
        '[DEFAULT]\nbackend = polling\nfindtime = 600\nbantime = 600\n'
        'maxretry = 2\nignoreself = false\nignoreip =\nusedns = no\n'
        '[{}]\nenabled = true\nfilter = isip-private\nlogpath = {}\n'
        'action = isip-private\n'.format(F2B_JAIL, error_log))
    # Never contact or modify the production Fail2Ban socket.
    client = ['fail2ban-client', '-c', str(jail), '-s', str(sock), '-p', str(pid)]
    # Reject daemon configuration failures before starting it.
    result = command(client + ['-t'], 20)
    if result.returncode:
        raise RuntimeError('Private Fail2Ban config invalid: ' + result.stdout[-1200:])
    # Record that startup was attempted so cleanup always runs.
    attempted = False
    try:
        # Fail closed if namespace identity changes unexpectedly.
        ensure_private_namespace()
        # Start the isolated daemon without involving systemctl.
        attempted = True
        result = command(client + ['start'], 30)
        if result.returncode:
            raise RuntimeError('Private Fail2Ban start failed: ' + result.stdout[-1800:])
        # Verify benign client traverses the complete real chain.
        first = request_from(port, BENIGN)
        if first != (0, '200'):
            raise RuntimeError('Benign HTTPS baseline unavailable: {}'.format(first))
        print('[PASS] Private Fail2Ban started; benign HTTPS chain available', flush=True)
        # Trigger real Nginx rate-limit errors from a different source address.
        results = [request_from(port, ATTACKER) for attempt in range(18)]
        if not any(status == '429' for code, status in results):
            raise RuntimeError('Real Nginx rate-limit did not emit HTTP 429: {}'.format(results))
        # Inspect rate-limit log before claiming it triggered the jail.
        lines = [line for line in error_log.read_text(errors='replace').splitlines()
                 if 'limiting requests' in line and
                 'by zone "{}"'.format(F2B_ZONE) in line and
                 'client: {},'.format(ATTACKER) in line]
        if len(lines) < 2:
            raise RuntimeError('Insufficient real rate-limit events: {}'.format(len(lines)))
        print('[PASS] Real Nginx emitted rate-limit errors from actual attacker source', flush=True)
        # Poll until the private daemon recognizes the attacker IP.
        for attempt in range(100):
            state = command(client + ['get', F2B_JAIL, 'banip'])
            if state.returncode == 0 and ATTACKER in state.stdout.split():
                break
            time.sleep(0.2)
        else:
            raise RuntimeError('Private Fail2Ban did not ban attacker: ' +
                               (log.read_text(errors='replace')[-1200:] if log.exists() else ''))
        # Ensure the real namespace firewall rule is installed, not just reported.
        rule = ['iptables', '-w', '-C', 'INPUT', '-s', ATTACKER,
                '-d', '127.0.0.1', '-p', 'tcp', '--dport', str(port), '-j', 'REJECT']
        ensure_private_namespace()
        if command(rule).returncode:
            raise RuntimeError('Private Fail2Ban firewall action not installed')
        # Verify source spoofing cannot block an unrelated client.
        state = command(client + ['get', F2B_JAIL, 'banip'])
        if FORGED in state.stdout.split() or BENIGN in state.stdout.split():
            raise RuntimeError('Unrelated or spoofed source incorrectly banned')
        # Verify packet-level block as distinct from an application HTTP 429.
        if request_from(port, ATTACKER)[0] == 0:
            raise RuntimeError('Banned source still establishes frontend HTTPS')
        # Verify benign source continues traversing the real Unix/TLS backend.
        if request_from(port, BENIGN) != (0, '200'):
            raise RuntimeError('Benign source blocked while attacker banned')
        print('[PASS] Actual private firewall ban blocks attacker; benign client reaches Apache TLS', flush=True)
        # Unban only the test-owned target address in the test-owned jail.
        command(client + ['set', F2B_JAIL, 'unbanip', ATTACKER])
        if command(rule).returncode == 0:
            raise RuntimeError('Private firewall rule survived unban')
        # The source may receive 429 until the rate-limit token refills; TCP must work.
        code, status = request_from(port, ATTACKER)
        if code != 0:
            raise RuntimeError('Unban failed to restore attacker TCP connectivity')
        print('[PASS] Fail2Ban unban removed rule and restored frontend HTTPS connectivity', flush=True)
    finally:
        # Always stop the test-owned daemon before namespace exit.
        if attempted and sock.exists():
            stopped = command(client + ['stop'], timeout=30)
            if stopped.returncode:
                raise RuntimeError('Failed to stop private Fail2Ban: ' + stopped.stdout[-1200:])
            print('[PASS] Private Fail2Ban daemon stopped', flush=True)

# Launch actual Nginx and private Fail2Ban in a brand-new network namespace.
def run_private_frontend(hosts, path, allowed, work, baseline):
    # Require explicit root privilege and required sandbox tools.
    for tool in ('unshare', 'ip', 'iptables', 'curl', 'fail2ban-client'):
        if not shutil.which(tool):
            raise RuntimeError('Missing private-network test prerequisite: ' + tool)
    # Record the original namespace to reject fallback into host networking.
    parent = os.readlink('/proc/self/ns/net')
    # Give child the unique active test socket path and expected Apache responses.
    payload = Path(work) / 'private-frontend-args.json'
    payload.write_text(json.dumps({'hosts': hosts, 'path': path, 'baseline': baseline,
                                   'work': str(work)}))
    # Enter a fresh network namespace only for Nginx, clients, and Fail2Ban.
    env = dict(os.environ, ISIP_WAF_TEST_PARENT_NETNS=parent)
    # Never run the child unless kernel netns setup succeeds.
    result = subprocess.run(['unshare', '--net', '--fork', '--', sys.executable,
                             str(Path(__file__).resolve()), '--private-frontend', str(payload)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, env=env, timeout=160)
    # Preserve all child output, including any failure diagnostics.
    if result.stdout:
        print(result.stdout, end='', flush=True)
    # Refuse success if child exits unsuccessfully.
    if result.returncode:
        raise RuntimeError('Private Nginx/Fail2Ban chain failed: exit {}'.format(result.returncode))
    print('[PASS] Private network namespace exited; its firewall rules were discarded', flush=True)

# Run the combined frontend while Anubis and Apache remain active in parent.
def private_frontend_child():
    # Demand the exact internal mode and input file.
    if len(sys.argv) != 3:
        raise RuntimeError('Unexpected private frontend arguments')
    # Verify the namespace before any firewall tool or child process starts.
    ensure_private_namespace()
    # Enable only the isolated loopback interface for test traffic.
    result = command(['ip', 'link', 'set', 'lo', 'up'])
    if result.returncode:
        raise RuntimeError('Cannot enable private loopback: ' + result.stdout)
    # Read only the parent-created test parameters.
    payload = json.loads(Path(sys.argv[2]).read_text())
    # Recheck candidate integrity from the namespace child.
    hosts = candidate_hosts()
    if hosts != payload['hosts']:
        raise RuntimeError('Parent and child candidate hostnames disagree')
    # Use the real nginx service identity, never a root-owned frontend.
    allowed = pwd.getpwnam(ALLOWED_USER)
    # Run Nginx against the actual transient Unix socket, with Apache TLS behind it.
    check_nginx_https(hosts, payload['path'], allowed,
                      payload['work'], payload['baseline'])
    # Complete a successful run only after full HTTPS and ban/unban checks.
    return 0

# Execute the complete integration test.
def main():
    # Require Linux and root for controlled credential switching.
    if not sys.platform.startswith('linux') or os.geteuid() != 0:
        # Clearly distinguish missing prerequisites from an isolation pass.
        print('[BLOCKED] Run on Linux with sudo after reviewing the source')
        # Return the blocked status.
        return 2
    # Require the actual installed tools.
    if not shutil.which('systemd-run') or not shutil.which('systemctl'):
        # Explain the missing service manager utilities.
        print('[BLOCKED] systemd-run and systemctl are required')
        # Return the blocked status.
        return 2
    # Require the installed Anubis executable.
    if not os.path.isfile('/usr/bin/anubis'):
        # Explain the missing dependency.
        print('[BLOCKED] /usr/bin/anubis is missing')
        # Return the blocked status.
        return 2
    # Verify the real candidate before creating temporary services.
    hosts = candidate_hosts()
    # Look up both real Linux accounts.
    allowed = pwd.getpwnam(ALLOWED_USER)
    # Look up the denied service identity.
    denied = pwd.getpwnam(DENIED_USER)
    # Resolve the permitted socket group.
    group = grp.getgrnam(ALLOWED_USER)
    # Reject service-account overlap.
    if allowed.pw_uid == denied.pw_uid or group.gr_gid == denied.pw_gid:
        # This would invalidate the negative control.
        raise RuntimeError('Probe accounts are not distinct')
    # Allocate a collision-resistant transient unit and runtime directory name.
    suffix = uuid.uuid4().hex[:12]
    # Limit the systemd object to this specific test run.
    unit = 'isip-waf-anubis-probe-' + suffix + '.service'
    # Request a distinct transient runtime directory.
    runtime = 'isip-waf-anubis-probe-' + suffix
    # Use a short, distinct dynamic username to satisfy systemd naming limits.
    dynamic_user = 'isipwaf' + suffix
    # Resolve the future Unix-socket path.
    path = '/run/' + runtime + '/anubis.sock'
    # Guard against existing units before doing anything privileged.
    if unit_property(unit, 'LoadState') != 'not-found':
        # Refuse to reuse or alter another service.
        raise RuntimeError('Transient unit name unexpectedly exists: ' + unit)
    # Require the real Apache backend helper before starting services.
    if not os.path.isfile('/usr/sbin/httpd'):
        raise RuntimeError('Installed Apache httpd executable missing')
    # Refuse to connect to any preexisting backend listener.
    if apache.port_in_use(apache.HTTP_PORT) or apache.port_in_use(apache.HTTPS_PORT):
        raise RuntimeError('Disposable Apache backend ports occupied; refusing to proceed')
    # Create a root-private temporary Apache configuration.
    apache_root = Path(tempfile.mkdtemp(prefix='isip-waf-patch13-apache-', dir='/run'))
    # Prepare an Apache configuration copied from the validated backend staging.
    apache.prepare(apache_root)
    # Start only this new Apache backend process group.
    apache_log = (apache_root / 'apache-launch.log').open('wb')
    backend = subprocess.Popen(['/usr/sbin/httpd', '-d', str(apache_root),
                                '-f', str(apache_root / 'conf/httpd.conf'), '-DFOREGROUND'],
                               stdout=apache_log, stderr=subprocess.STDOUT,
                               start_new_session=True)
    try:
        apache.wait_for_start(backend)
        # Refuse to proceed without matching trusted Apache hostnames.
        if set(apache.get_hosts()) != set(hosts):
            raise RuntimeError('Apache TLS vhost names disagree with candidate 0008')
        print('[PASS] Disposable real Apache HTTP/HTTPS listeners started')
    except Exception:
        apache.stop_process(backend)
        apache_log.close()
        shutil.rmtree(str(apache_root), ignore_errors=True)
        raise
    # Remember whether this invocation created the transient unit.
    started = False
    # Keep policy files only in a disposable directory.
    try:
        # Create a temporary policy directory under /run; DynamicUser has PrivateTmp.
        with tempfile.TemporaryDirectory(prefix='isip_waf_anubis_dynamic_', dir='/run') as work:
            # Permit the transient dynamic UID and nginx to traverse the directory.
            os.chmod(work, 0o755)
            # Locate the synthetic ALLOW policy.
            policy = os.path.join(work, 'allow.yaml')
            # Write the already exercised minimal policy.
            with open(policy, 'w') as stream:
                # Permit all requests for transport verification only.
                stream.write('bots:\n  - name: rehearsal-allow\n    action: ALLOW\n    expression: "true"\n')
            # Allow the dynamic UID to read this non-secret test policy.
            os.chmod(policy, 0o644)
            # Define the transient unit with a dynamic UID and nginx primary group.
            args = [
                'systemd-run', '--unit=' + unit,
                '--description=Disposable WAFctl Anubis socket permission test',
                '--property=DynamicUser=yes',
                '--property=User=' + dynamic_user,
                '--property=Group=' + ALLOWED_USER,
                '--property=RuntimeDirectory=' + runtime,
                '--property=RuntimeDirectoryMode=0755',
                '--property=Restart=no',
                '--setenv=BIND_NETWORK=unix',
                '--setenv=BIND=' + path,
                '--setenv=SOCKET_MODE=0660',
                '--setenv=POLICY_FNAME=' + policy,
                '--setenv=TARGET=https://127.0.0.1:' + str(apache.HTTPS_PORT),
                '--setenv=TARGET_SNI=auto',
                '--setenv=TARGET_INSECURE_SKIP_VERIFY=false',
                '--setenv=METRICS_BIND=127.0.0.1:0',
                '/usr/bin/anubis'
            ]
            # Schedule cleanup even if systemd starts but returns an error.
            started = True
            # Start only this uniquely identified transient service.
            launch = command(args, 15)
            # Reject startup failures without masking the diagnostics.
            if launch.returncode != 0:
                # Surface exactly what systemd reported.
                # Capture the service's journal before the cleanup stops the unit.
                journal = command(['journalctl', '-u', unit, '-b', '-n', '60',
                                   '--no-pager', '-o', 'short-iso'], 10)
                # Report both launch and service-manager diagnostics.
                raise RuntimeError('Transient service start failed: ' + launch.stdout[-1000:]
                                   + '\n[UNIT JOURNAL]\n' + journal.stdout[-5000:])
            # Wait a limited amount of time for the real Unix socket.
            deadline = time.monotonic() + 12
            # Examine both the socket and service state.
            while time.monotonic() < deadline:
                # Stop when Anubis has created its socket.
                if os.path.exists(path) and stat.S_ISSOCK(os.stat(path).st_mode):
                    # Socket creation is complete.
                    break
                # Refuse a failed transient service.
                if unit_property(unit, 'ActiveState') == 'failed':
                    # Explain which unit needs journal inspection.
                    # Capture the unit journal while the failing unit is still present.
                    journal = command(['journalctl', '-u', unit, '-b', '-n', '60',
                                       '--no-pager', '-o', 'short-iso'], 10)
                    # Include the service-specific failure reason.
                    raise RuntimeError('Transient Anubis failed: ' + unit + '\n' + journal.stdout[-5000:])
                # Avoid busy waiting.
                time.sleep(0.2)
            # Reject a missing real socket.
            else:
                # Explain where startup stalled.
                raise RuntimeError('Anubis Unix socket not ready: ' + path)
            # Read kernel-provided socket metadata.
            metadata = os.stat(path)
            # Confirm the socket has exactly the intended group and mode.
            if metadata.st_gid != group.gr_gid or stat.S_IMODE(metadata.st_mode) != SOCKET_MODE:
                # Report actual ownership on an unexpected configuration.
                raise RuntimeError('Unexpected socket UID/GID/mode: {}/{}/{}'.format(
                    metadata.st_uid, metadata.st_gid, oct(stat.S_IMODE(metadata.st_mode))))
            # Verify the actual systemd-assigned user is not root or nginx.
            if metadata.st_uid in (0, allowed.pw_uid, denied.pw_uid):
                # Detect a broken dynamic-identity boundary.
                raise RuntimeError('Socket owner is not a separate dynamic user')
            # Print the actual kernel-observed metadata.
            print('[PASS] Real Anubis socket UID={} GID={} mode=0660'.format(
                metadata.st_uid, metadata.st_gid))
            # Attempt the Unix HTTP request as the real nginx account.
            positive = probe_as(allowed, path)
            # Require a successful connection through real Anubis to the backend.
            if positive.get('uid') != allowed.pw_uid or not positive.get('ok'):
                # Report denial or routing failure explicitly.
                raise RuntimeError('nginx identity failed to reach real Anubis: {}'.format(positive))
            # Report the positive access-control result.
            print('[PASS] nginx accessed real DynamicUser Anubis and reached Apache TLS')
            # Attempt the same endpoint as the separate apache account.
            negative = probe_as(denied, path)
            # Reject an unauthorized connection even if Anubis returns an error.
            if negative.get('uid') != denied.pw_uid or negative.get('errno') != errno.EACCES:
                # Distinguish a true access denial from a broken service.
                raise RuntimeError('apache not denied with EACCES: {}'.format(negative))
            # Report the genuine unauthorized-user denial.
            print('[PASS] apache denied by real Anubis socket permissions')
            # Exercise private TLS through a real unprivileged Nginx master.
            # Keep real systemd Anubis + Apache alive while frontend/firewall run privately.
            baseline = {host: list(tls_probe(apache.HTTPS_PORT, host, True)) for host in hosts}
            # JSON needs string encodings for Location headers.
            baseline = {key: [value[0], value[1].decode('latin1') if value[1] is not None else None, value[2]] for key, value in baseline.items()}
            run_private_frontend(hosts, path, allowed, work, baseline)
            # State the exact scope of the test.
            print('[LIMITATION] Candidate Nginx is copied with only private listener, socket, TLS certificate and runtime path substitutions')
            # State remaining integration gaps without overstating this result.
            print('[PASS] Candidate 0008 Unix/TLS HTTPS chain enforced by private Fail2Ban firewall')
            print('[LIMITATION] Host Apache TCP firewall ownership ACL is NOT part of this test; no host firewall rules installed')
            print('[LIMITATION] DynamicUser unit uses temporary systemd-run properties, not the installed candidate service template')
            print('[LIMITATION] Frontend TLS uses test certificate; Apache backend TLS is verified by Anubis')
            # Report successful test execution.
            return 0
    # Stop this test's service and backend even after a failure.
    finally:
        # Stop the uniquely named transient unit, if started.
        if started:
            # Send a bounded shutdown request to systemd.
            shutdown = command(['systemctl', 'stop', unit, '--no-pager'], 15)
            # Report cleanup without hiding an unsuccessful stop.
            print('[{}] Transient Anubis stop: {}'.format(
                'PASS' if shutdown.returncode == 0 else 'WARN', unit))
        # Stop only the disposable Apache process group.
        apache.stop_process(backend)
        apache_log.close()
        shutil.rmtree(str(apache_root), ignore_errors=True)
        print('[INFO] Disposable Apache stopped')

# Run the test when invoked from a terminal.
if __name__ == '__main__':
    # Convert expected failures to nonzero shell status.
    try:
        # Execute and exit with the test result.
        if len(sys.argv) > 1 and sys.argv[1] == '--private-frontend':
            sys.exit(private_frontend_child())
        if len(sys.argv) != 1:
            raise RuntimeError('Unexpected arguments')
        sys.exit(main())
    # Print failures without a misleading security pass.
    except (OSError, RuntimeError, KeyError, subprocess.TimeoutExpired) as error:
        # Retain actionable diagnostics.
        print('[FAIL] {}'.format(error))
        # Exit unsuccessfully.
        sys.exit(1)

# end of file
