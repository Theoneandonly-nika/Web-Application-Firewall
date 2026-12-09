#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_anubis_dynamic_socket_test.py
#
# purpose: Test a disposable systemd DynamicUser Anubis Unix socket.
#
# safety: Requires explicit sudo. Creates one uniquely named transient unit.
#         Does not edit existing units, accounts, firewall, or production files.
#         Stops only the unit created by this invocation.
#
# revision history:
# 20261110 (NE): test actual nginx worker against DynamicUser Anubis.
# 20261106 (NE): initial real Anubis DynamicUser socket permission test.
#
# Import the standard Python libraries.
import errno
import grp
import http.client
import http.server
import json
import os
import pwd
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
                # Emulate the identity headers supplied by the trusted Nginx proxy.
                request = (b'GET / HTTP/1.1\r\n'
                           b'Host: socket-test.invalid\r\n'
                           b'X-Real-IP: 127.0.0.1\r\n'
                           b'X-Forwarded-For: 127.0.0.1\r\n'
                           b'Connection: close\r\n\r\n')
                # Submit the complete request to the disposable Anubis instance.
                client.sendall(request)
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

# Exercise the actual Nginx worker against the systemd-managed Anubis socket.
def probe_real_nginx(work, socket_path, account):

    # Require the real installed binaries.
    nginx = shutil.which('nginx')
    setpriv = shutil.which('setpriv')

    if not nginx or not setpriv:
        raise RuntimeError('Nginx or setpriv is unavailable')

    # Create a disposable runtime owned by the nginx account.
    runtime = os.path.join(work, 'nginx-worker')
    os.mkdir(runtime, 0o700)
    os.chown(runtime, account.pw_uid, account.pw_gid)

    # Create Nginx's temporary directories.
    for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
        os.mkdir(os.path.join(runtime, name), 0o700)
        os.chown(os.path.join(runtime, name),
                 account.pw_uid, account.pw_gid)

    # Choose an unprivileged loopback port.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]

    # Generate a minimal configuration with no production includes.
    config = os.path.join(runtime, 'nginx.conf')

    content = (
        'worker_processes 1;\n'
        'pid {runtime}/nginx.pid;\n'
        'error_log {runtime}/error.log notice;\n'
        'events {{ worker_connections 128; }}\n'
        'http {{\n'
        '  access_log off;\n'
        '  client_body_temp_path {runtime}/client_body;\n'
        '  proxy_temp_path {runtime}/proxy;\n'
        '  fastcgi_temp_path {runtime}/fastcgi;\n'
        '  uwsgi_temp_path {runtime}/uwsgi;\n'
        '  scgi_temp_path {runtime}/scgi;\n'
        '  server {{\n'
        '    listen 127.0.0.1:{port};\n'
        '    server_name socket-test.invalid;\n'
        '    location / {{\n'
        '      proxy_pass http://unix:{socket_path}:;\n'
        '      proxy_set_header Host $host;\n'
        '      proxy_set_header X-Real-IP $remote_addr;\n'
        '      proxy_set_header X-Forwarded-For $remote_addr;\n'
        '      proxy_set_header X-Forwarded-Proto $scheme;\n'
        '    }}\n'
        '  }}\n'
        '}}\n'
    ).format(runtime=runtime, port=port, socket_path=socket_path)

    # Store the configuration in the private runtime directory.
    with open(config, 'w') as stream:
        stream.write(content)

    # Allow the Nginx account to read its configuration.
    os.chown(config, account.pw_uid, account.pw_gid)
    os.chmod(config, 0o600)

    # Always execute both syntax validation and Nginx as nginx.
    credentials = [
        setpriv,
        '--reuid=' + str(account.pw_uid),
        '--regid=' + str(account.pw_gid),
        '--clear-groups',
    ]

    # Validate the exact disposable configuration as the real identity.
    check = subprocess.run(
        credentials + [nginx, '-t', '-c', config, '-p', runtime + '/'],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        timeout=10,
    )

    if check.returncode != 0:
        raise RuntimeError('Nginx syntax failed: ' + check.stdout[-1000:])

    print('[PASS] Real nginx identity validated disposable Nginx configuration')

    # Launch Nginx with stdout redirected to a disposable log.
    logfile = os.path.join(work, 'nginx-worker.log')
    process = None

    try:
        with open(logfile, 'wb') as output:
            process = subprocess.Popen(
                credentials + [
                    nginx, '-c', config, '-p', runtime + '/',
                    '-g', 'daemon off;',
                ],
                stdout=output,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

            # Read the effective UID from Linux process status.
            def process_uid(pid):
                with open('/proc/{}/status'.format(pid), 'r') as stream:
                    for line in stream:
                        if line.startswith('Uid:'):
                            return int(line.split()[2])
                raise RuntimeError('Process UID unavailable: {}'.format(pid))

            # Wait for setpriv to execute Nginx under the intended identity.
            identity_deadline = time.monotonic() + 5

            while True:
                if process.poll() is not None:
                    raise RuntimeError('Nginx exited during identity verification')

                try:
                    actual_uid = process_uid(process.pid)
                    with open('/proc/{}/comm'.format(process.pid)) as stream:
                        executable = stream.read().strip()
                except (FileNotFoundError, ProcessLookupError):
                    raise RuntimeError('Nginx process disappeared')

                if actual_uid == account.pw_uid and executable == 'nginx':
                    break

                if time.monotonic() >= identity_deadline:
                    raise RuntimeError(
                        'Nginx did not start with expected identity: '
                        'UID={} process={}'.format(actual_uid, executable)
                    )

                time.sleep(0.05)

            # Verify an actual worker exists under the same account.
            deadline = time.monotonic() + 10
            success = False

            while time.monotonic() < deadline:

                if process.poll() is not None:
                    raise RuntimeError('Disposable Nginx exited unexpectedly')

                # Inspect the kernel's child-process inventory.
                children_path = '/proc/{0}/task/{0}/children'.format(process.pid)

                with open(children_path, 'r') as stream:
                    children = stream.read().split()

                # Require an actual worker process under nginx's UID.
                workers = []

                for child in children:
                    try:
                        child_pid = int(child)

                        if process_uid(child_pid) != account.pw_uid:
                            continue

                        with open('/proc/{}/comm'.format(child_pid)) as stream:
                            child_name = stream.read().strip()

                        if child_name == 'nginx':
                            workers.append(child_pid)

                    except (FileNotFoundError, ProcessLookupError):
                        continue

                if not workers:
                    time.sleep(0.1)
                    continue

                # Exercise the real Nginx frontend, not a simulated socket client.
                connection = None

                try:
                    connection = http.client.HTTPConnection(
                        '127.0.0.1', port, timeout=3
                    )

                    connection.request(
                        'GET', '/',
                        headers={
                            'Host': 'socket-test.invalid',
                            'Connection': 'close',
                        },
                    )

                    response = connection.getresponse()
                    body = response.read(65536)

                    if response.status == 200 and body == MARKER:
                        success = True
                        break

                except (OSError, http.client.HTTPException):
                    pass

                finally:
                    if connection is not None:
                        connection.close()

                time.sleep(0.1)

            if not success:
                raise RuntimeError(
                    'Real Nginx worker did not reach DynamicUser Anubis'
                )

            print('[PASS] Real nginx worker UID={} reached systemd Anubis'.format(
                account.pw_uid
            ))
            print('[PASS] Real Nginx -> DynamicUser Anubis -> HTTP backend')

    finally:
        # Terminate only the process launched by this test.
        if process is not None and process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=5)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

            print('[PASS] Disposable Nginx master stopped')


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
    # Use a short, unique username compatible with systemd 239.
    dynamic_user = 'wafp' + suffix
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
            # Permit the transient dynamic UID to traverse the directory.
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
                raise RuntimeError('Transient service start failed: ' + launch.stdout[-1000:])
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
                    raise RuntimeError('Transient Anubis failed; inspect journalctl -u ' + unit)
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
            # Exercise the same socket through the actual Nginx worker.
            probe_real_nginx(work, path, allowed)
            # State the exact scope of the test.
            print('[BLOCKED] 15-domain routing with systemd DynamicUser not exercised here')
            # State the remaining backend isolation problem.
            print('[BLOCKED] Apache TCP isolation and Fail2Ban not tested')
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
