#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_candidate_0008_dynamic_https_test.py
#
# purpose: Test candidate-derived private HTTPS through a real systemd DynamicUser Anubis Unix socket.
#
# safety: Requires explicit sudo. Creates one uniquely named transient unit.
#         Does not edit existing units, accounts, firewall, or production files.
#         Stops only the unit created by this invocation.
#
# revision history:
# 20261113 (NE): supply trusted client-IP header in direct nginx-UID probe; verify proxy overwrites untrusted header.
# 20261113 (NE): use short dynamic username and capture failed transient-unit diagnostics.
# 20261113 (NE): add candidate-0008 derived 13-host Nginx HTTPS-to-DynamicUser socket rehearsal.
# 20261106 (NE): initial real Anubis DynamicUser socket permission test.
#
# Import the standard Python libraries.
import errno
import grp
import http.server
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
import threading
import time
import uuid

# Define the expected service identities and socket mode.
ALLOWED_USER = 'nginx'
DENIED_USER = 'apache'
SOCKET_MODE = 0o660
# Use a distinct response marker from the disposable backend.
MARKER = b'ISIP_WAF_DYNAMIC_ANUBIS_OK'

# Locate the source candidate without relying on the shell working directory.
ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / 'staging/production-cutover/frontend-candidate-0008'
SOLD = {'retired.example.test', 'www.retired.example.test'}

# Serve an inert HTTP endpoint on a kernel-assigned loopback port.
class Handler(http.server.BaseHTTPRequestHandler):
    # Respond to any GET request with the fixed marker.
    def do_GET(self):
        # Send the successful status line.
        self.send_response(200)
        # State the exact response size.
        self.send_header('Content-Length', str(len(MARKER)))
        # End the HTTP headers.
        self.end_headers()
        # Return the expected body.
        self.wfile.write(MARKER)

    # Suppress noisy per-request backend logs.
    def log_message(self, format_string, *args):
        # Use the overall test report instead.
        return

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
                    b'GET / HTTP/1.1\r\n'
                    b'Host: socket-test.invalid\r\n'
                    b'X-Real-IP: 127.0.0.1\r\n'
                    b'X-Forwarded-For: 127.0.0.1\r\n'
                    b'Connection: close\r\n\r\n'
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
                                and MARKER in response)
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

# Request HTTPS using the actual SNI and Host without editing DNS.
def tls_probe(port, host):
    # The certificate is generated only for this disposable test; no trust claim.
    context = ssl._create_unverified_context()
    # Connect only to a kernel-selected loopback listener.
    with socket.create_connection(('127.0.0.1', port), timeout=4) as plain:
        with context.wrap_socket(plain, server_hostname=host) as client:
            client.settimeout(4)
            request = ('GET /__isip_waf_dynamic_https_test__ HTTP/1.1\r\n'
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
    return response

# Exercise real Nginx HTTPS -> real transient DynamicUser Anubis -> local backend.
def check_nginx_https(hosts, path, allowed, work):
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
    # Generate one named vhost per exact candidate hostname.
    vhosts = []
    for host in hosts:
        vhosts.append('''        server {
            listen 127.0.0.1:%d ssl;
            server_name %s;
            ssl_certificate %s;
            ssl_certificate_key %s;
            location / {
                proxy_pass http://unix:%s:;
                proxy_set_header Host $host;
                proxy_set_header X-Forwarded-For $remote_addr;
                proxy_set_header X-Real-IP $remote_addr;
                proxy_set_header X-Forwarded-Proto https;
            }
        }
''' % (port, host, cert, key, path))
    # Use only ephemeral logs, pid files and unprivileged temp directories.
    config = directory / 'nginx.conf'
    content = '''worker_processes 1;
error_log %s error;
pid %s;
events { worker_connections 128; }
http {
    access_log off;
    client_body_temp_path %s;
    proxy_temp_path %s;
    fastcgi_temp_path %s;
    uwsgi_temp_path %s;
    scgi_temp_path %s;
%s
}
''' % (directory / 'error.log', directory / 'nginx.pid',
       directory / 'client_body', directory / 'proxy', directory / 'fastcgi',
       directory / 'uwsgi', directory / 'scgi', ''.join(vhosts))
    # Refuse to run if the generated frontend stops replacing untrusted IP headers.
    if ('proxy_set_header X-Real-IP $remote_addr;' not in content or
            'proxy_set_header X-Forwarded-For $remote_addr;' not in content):
        raise RuntimeError('Disposable Nginx must overwrite client-supplied IP headers')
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
    print('[PASS] Candidate-derived 13-host disposable Nginx HTTPS syntax')
    # Maintain a handle only to this newly created process.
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
        # Verify each candidate hostname reaches the real Anubis Unix socket.
        for host in hosts:
            response = tls_probe(port, host)
            if b' 200 ' not in response.split(b'\r\n', 1)[0] or MARKER not in response:
                raise RuntimeError('HTTPS chain failed for {}: {}'.format(
                    host, response[:300]))
            print('[PASS] HTTPS {} -> DynamicUser Unix Anubis -> disposable backend'.format(host))
        print('[PASS] 13/13 candidate-derived HTTPS host routing checks')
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
    # Prepare the temporary backend before launching Anubis.
    backend = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    # Obtain its kernel-assigned port.
    port = backend.server_address[1]
    # Launch an isolated backend thread.
    thread = threading.Thread(target=backend.serve_forever)
    # Ensure a broken test cannot block interpreter shutdown.
    thread.daemon = True
    # Start the local-only HTTP backend.
    thread.start()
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
                '--setenv=TARGET=http://127.0.0.1:' + str(port),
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
            print('[PASS] nginx accessed real Anubis and reached disposable backend')
            # Attempt the same endpoint as the separate apache account.
            negative = probe_as(denied, path)
            # Reject an unauthorized connection even if Anubis returns an error.
            if negative.get('uid') != denied.pw_uid or negative.get('errno') != errno.EACCES:
                # Distinguish a true access denial from a broken service.
                raise RuntimeError('apache not denied with EACCES: {}'.format(negative))
            # Report the genuine unauthorized-user denial.
            print('[PASS] apache denied by real Anubis socket permissions')
            # Exercise private TLS through a real unprivileged Nginx master.
            check_nginx_https(hosts, path, allowed, work)
            # State the exact scope of the test.
            print('[LIMITATION] HTTPS vhosts are candidate-derived disposable equivalents, not the unchanged staged Nginx config')
            # State the remaining backend isolation problem.
            print('[LIMITATION] Backend is disposable HTTP, not Apache TLS; backend isolation and Fail2Ban not tested')
            print('[LIMITATION] DynamicUser unit uses a unique test runtime directory, not installed candidate service template')
            print('[LIMITATION] Self-signed frontend TLS is not production certificate validation')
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
        # Stop the disposable HTTP backend.
        backend.shutdown()
        # Close its loopback socket.
        backend.server_close()
        # Reap its handler thread.
        thread.join(timeout=4)

# Run the test when invoked from a terminal.
if __name__ == '__main__':
    # Convert expected failures to nonzero shell status.
    try:
        # Execute and exit with the test result.
        sys.exit(main())
    # Print failures without a misleading security pass.
    except (OSError, RuntimeError, KeyError, subprocess.TimeoutExpired) as error:
        # Retain actionable diagnostics.
        print('[FAIL] {}'.format(error))
        # Exit unsuccessfully.
        sys.exit(1)

# end of file
