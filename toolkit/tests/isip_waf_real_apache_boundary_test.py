#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_real_apache_boundary_test.py
#
# purpose: Verify real Apache TCP access enforcement in a private network namespace.
#
# safety: Host firewall and production Apache configurations are never modified.
#         This test runs an isolated Apache instance and namespace-scoped rule.
#
# limitations: The authorized caller is the nginx test identity, not real Anubis.
#              This is an Apache isolation milestone, not the full 15-host chain.
#
# revision history:
# 20261107 (NE): initial real-Apache namespace-isolation test.
#
# Import argument parsing.
import argparse
# Import access-account information.
import grp
# Import source-code inspection for restricted child probes.
import inspect
# Import JSON result handling.
import json
# Import Unix signal handling.
import signal
# Import file and process functions.
import os
# Import account identification.
import pwd
# Import system executable discovery.
import shutil
# Import TCP networking.
import socket
# Import process creation.
import subprocess
# Import interpreter execution.
import sys
# Import temporary workspace management.
import tempfile
# Import polling delays.
import time
# Define a private listener address.
HOST = '127.0.0.1'
# Define a response marker that cannot be confused with a default page.
MARKER = b'ISIP_WAF_REAL_APACHE_OK'
# Define the documentation-only forged address.
FORGED_IP = '203.0.113.77'
# Define a predictable bounded startup duration.
START_ATTEMPTS = 30

# Raise a descriptive test failure.
def fail(message):
    # Throw an exception handled by the entry point.
    raise RuntimeError(message)

# Run a command without a shell and check its status.
def command(arguments, timeout=10):
    # Capture command output for actionable diagnostics.
    result = subprocess.run(arguments, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True,
                            timeout=timeout)
    # Reject unsuccessful system operations.
    if result.returncode != 0:
        # Include the command's diagnostic output.
        fail('{}: {}'.format(' '.join(arguments),
                             (result.stderr + result.stdout)[-1200:]))
    # Return the captured output.
    return result.stdout

# Probe the isolated Apache backend from a child identity.
def probe_child(port):
    # Catch connection errors independently from HTTP status errors.
    try:
        # Establish a bounded TCP connection.
        with socket.create_connection((HOST, port), timeout=2) as client:
            # Send a recognizable request with forged forwarding headers.
            request = ('GET /index.html HTTP/1.0\r\n'
                       'Host: test.invalid\r\n'
                       'X-Forwarded-For: {}\r\n'
                       'X-Real-IP: {}\r\n\r\n').format(FORGED_IP, FORGED_IP)
            # Deliver the test request.
            client.sendall(request.encode('ascii'))
            # Gather the small HTTP response.
            response = b''
            # Read until the connection closes or reaches the ceiling.
            while len(response) < 16384:
                # Read the next response fragment.
                chunk = client.recv(4096)
                # Stop at EOF.
                if not chunk:
                    # End the loop.
                    break
                # Append the response bytes.
                response += chunk
        # Distinguish a real 200 response from an error body.
        status_ok = response.startswith(b'HTTP/1.1 200 ') or response.startswith(b'HTTP/1.0 200 ')
        # Return the observed result without guessing its cause.
        return {'connected': bool(status_ok and MARKER in response),
                'tcp_reached': bool(response), 'error': '',
                'status': response.split(b'\r\n', 1)[0].decode('ascii', 'replace')}
    # Record kernel network errors.
    except OSError as error:
        # Preserve the actual denial reason.
        return {'connected': False, 'tcp_reached': False,
                'error': '{}: {}'.format(type(error).__name__, error),
                'status': ''}

# Drop all root credentials in a child before connecting.
def drop_privileges(username):
    # Resolve the selected existing account.
    account = pwd.getpwnam(username)
    # Clear supplementary groups that could bypass the test policy.
    os.setgroups([])
    # Adopt the target account's primary group.
    os.setgid(account.pw_gid)
    # Adopt the target account's UID.
    os.setuid(account.pw_uid)

# Perform a probe without reopening a root-owned source file.
def probe_as(username, port):
    # Assemble standalone code using the reviewed probe function.
    code = ('import json\nimport socket\n'
            'HOST = {!r}\n'.format(HOST) +
            'MARKER = {!r}\n'.format(MARKER) +
            'FORGED_IP = {!r}\n'.format(FORGED_IP) +
            inspect.getsource(probe_child) +
            '\nprint(json.dumps(probe_child(int(__import__("sys").argv[1]))))\n')
    # Run the code under the target UID and GID.
    result = subprocess.run([sys.executable, '-c', code, str(port)],
                            preexec_fn=lambda: drop_privileges(username),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=7)
    # Require an actual executed probe rather than mistaking startup failure for denial.
    if result.returncode != 0:
        # Report why the child could not run.
        fail('Probe as {} failed: {}'.format(username, result.stderr[-1000:]))
    # Parse the child's explicit result.
    return json.loads(result.stdout)

# Request an unused local test port.
def available_port():
    # Reserve an ephemeral loopback port momentarily.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        # Bind in this disposable namespace only.
        listener.bind((HOST, 0))
        # Return the allocated port.
        return listener.getsockname()[1]

# Prepare a complete test-only Apache configuration.
def write_apache_config(work, port):
    # Create a publicly traversable directory for the Apache worker.
    os.chmod(work, 0o755)
    # Create the document root with appropriate read permissions.
    document_root = os.path.join(work, 'www')
    # Create the web root.
    os.mkdir(document_root, 0o755)
    # Create the fixed response file.
    with open(os.path.join(document_root, 'index.html'), 'wb') as stream:
        # Write a deterministic marker.
        stream.write(MARKER)
    # Allow Apache workers to read the disposable test page.
    os.chmod(os.path.join(document_root, 'index.html'), 0o644)
    # Allow Apache workers to traverse the disposable document root.
    os.chmod(document_root, 0o755)
    # Locate an installed MIME-types configuration.
    mime_candidates = (
        '/etc/mime.types',
        '/etc/httpd/conf/mime.types'
    )
    # Select an existing readable MIME-types file.
    mime_path = next(
        (name for name in mime_candidates if os.path.isfile(name)),
        None
    )
    # Reject missing MIME configuration before launching Apache.
    if mime_path is None:
        fail('No installed MIME-types configuration was found')
    # Build only the Apache directives needed for the rehearsal.
    config = '\n'.join([
        'ServerRoot "/etc/httpd"',
        'DefaultRuntimeDir "{}"'.format(work),
        'IncludeOptional conf.modules.d/*.conf',
        'ServerName localhost',
        'TypesConfig "{}"'.format(mime_path),
        'Listen {}:{}'.format(HOST, port),
        'PidFile "{}"'.format(os.path.join(work, 'httpd.pid')),
        'ErrorLog "{}"'.format(os.path.join(work, 'httpd-error.log')),
        'LogLevel warn',
        'User apache',
        'Group apache',
        'DocumentRoot "{}"'.format(document_root),
        '<Directory "{}">'.format(document_root),
        '  Require all granted',
        '  AllowOverride None',
        '</Directory>',
        ''])
    # Select a private test configuration file.
    path = os.path.join(work, 'httpd.conf')
    # Write the isolated configuration.
    with open(path, 'w') as stream:
        # Persist the exact directives.
        stream.write(config)
    # Return the file path.
    return path

# Start the real Apache process and enforce a namespace-scoped firewall.
def isolated_test(parent_namespace):
    # Read the current and original host namespaces.
    current = os.readlink('/proc/self/ns/net')
    # Compare with the parent and PID 1 namespace before any iptables call.
    if current in (parent_namespace, os.readlink('/proc/1/ns/net')):
        # Refuse operations in the host network namespace.
        fail('Refusing firewall changes in host network namespace')
    # Report the isolation boundary.
    print('[PASS] Separate network namespace established', flush=True)
    # Bring up loopback only within the new namespace.
    command(['ip', 'link', 'set', 'lo', 'up'])
    # Validate the test service identities.
    group = grp.getgrnam('nginx').gr_gid
    # Prevent false assertions if account groups differ.
    if pwd.getpwnam('nginx').pw_gid != group:
        # Reject an incompatible authorized identity.
        fail('nginx primary GID does not match its group')
    # Confirm the second identity is outside the authorized group.
    if pwd.getpwnam('apache').pw_gid == group:
        # Reject ambiguous authorization.
        fail('apache has the same primary group as nginx')
    # Use a fresh workspace for the isolated Apache process.
    with tempfile.TemporaryDirectory(prefix='isip_waf_real_apache_') as work:
        # Allocate an ephemeral port in the new namespace.
        port = available_port()
        # Generate test-only configuration and document root.
        config = write_apache_config(work, port)
        # Check configuration without touching the installed Apache service.
        command(['/usr/sbin/httpd', '-t', '-f', config])
        # Report successful configuration parsing.
        print('[PASS] Disposable real Apache syntax validated', flush=True)
        # Launch the test instance in foreground, not with systemctl.
        process = subprocess.Popen(['/usr/sbin/httpd', '-DFOREGROUND', '-f', config],
                                   stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, start_new_session=True)
        # Always release the test process before removing its files.
        try:
            # Poll the listener for a bounded duration.
            for attempt in range(START_ATTEMPTS):
                # Fail promptly if Apache exited.
                if process.poll() is not None:
                    # Return the startup diagnostic.
                    # Collect Apache's configured error log before cleanup.
                    log_path = os.path.join(work, 'httpd-error.log')
                    # Initialize the diagnostic for a missing log.
                    log_text = 'Apache error log was not created'
                    # Read the log when Apache wrote one.
                    if os.path.isfile(log_path):
                        # Open the log with replacement for invalid text.
                        with open(log_path, 'r', errors='replace') as stream:
                            # Preserve the final diagnostic messages.
                            log_text = stream.read()[-4000:]
                    # Collect the process's standard error as well.
                    stderr_text = process.stderr.read().decode(
                        'utf-8', 'replace')[-2000:]
                    # Report the exit code and both diagnostic sources.
                    fail('Disposable Apache exited with code {}. '
                         'Apache error log: {}. stderr: {}'.format(
                             process.returncode, log_text, stderr_text))
                # Check whether the local listener responds.
                try:
                    # Use a short successful-response probe.
                    with socket.create_connection((HOST, port), timeout=0.2):
                        # Confirm readiness.
                        break
                # Retry during normal startup.
                except OSError:
                    # Wait briefly before the next check.
                    time.sleep(0.1)
            # Fail rather than running firewall tests without an active listener.
            else:
                # Report failed readiness.
                fail('Disposable Apache did not open its listener')
            # Validate the baseline connectivity of both accounts.
            for username in ('nginx', 'apache'):
                # Probe from the actual service account identity.
                result = probe_as(username, port)
                # Require successful delivery to real Apache.
                if not result['connected']:
                    # Report the exact baseline evidence.
                    fail('Baseline {} probe failed: {}'.format(username, result))
            # Report that the pre-firewall baseline is valid.
            print('[PASS] nginx and apache both reached real Apache before filtering', flush=True)
            # Install a target-port-specific rule only in the isolated namespace.
            command(['iptables', '-I', 'OUTPUT', '1', '-o', 'lo', '-d', HOST,
                     '-p', 'tcp', '--dport', str(port), '-m', 'owner',
                     '!', '--gid-owner', str(group), '-j', 'REJECT',
                     '--reject-with', 'tcp-reset'])
            # Confirm authorized access is still functional.
            authorized = probe_as('nginx', port)
            # Reject accidental denial of the permitted group.
            if not authorized['connected']:
                # Fail with the observed response.
                fail('Authorized nginx probe failed: {}'.format(authorized))
            # Report a successful allowed connection.
            print('[PASS] nginx group can reach real Apache after filtering', flush=True)
            # Attempt an unauthorized local connection as apache.
            rejected = probe_as('apache', port)
            # Require a real TCP connection failure, not an HTTP error page.
            if rejected['connected'] or rejected['tcp_reached'] or not rejected['error']:
                # Do not mistake a refused HTTP response for a kernel denial.
                fail('Unauthorized apache connection was not blocked: {}'.format(rejected))
            # Report the observed kernel denial.
            print('[PASS] apache UID denied direct TCP access to real Apache', flush=True)
            # Explain which untested security properties remain.
            print('[BLOCKED] Real Anubis DynamicUser and Nginx chain not combined here', flush=True)
            # Explain the authorized group distinction.
            print('[BLOCKED] Production Anubis group ownership and host firewall not configured', flush=True)
            # Explain remaining application testing.
            print('[BLOCKED] 15-domain routing and mod_remoteip log integrity not exercised', flush=True)
            # Report successful scoped kernel enforcement.
            print('[PASS] Real Apache namespace boundary test complete', flush=True)
        # Ensure Apache shuts down even if a probe fails.
        finally:
            # Terminate the disposable Apache process group, including workers.
            try:
                # Signal only the process group created for this test.
                os.killpg(process.pid, signal.SIGTERM)
            # Handle a group that already exited.
            except ProcessLookupError:
                # No live group needs signaling.
                pass
            # Wait for the foreground process to finish.
            try:
                # Reap the test-owned Apache parent.
                process.communicate(timeout=5)
            # Escalate only against the disposable process group.
            except subprocess.TimeoutExpired:
                # Kill the remaining test process group.
                os.killpg(process.pid, signal.SIGKILL)
                # Reap the foreground process.
                process.communicate(timeout=5)
            # Confirm shutdown of the foreground supervisor.
            print('[PASS] Disposable Apache supervisor stopped', flush=True)

# Select the parent launcher or isolated child.
def main():
    # Create the argument parser.
    parser = argparse.ArgumentParser()
    # Mark the namespace child explicitly.
    parser.add_argument('--namespace', action='store_true')
    # Carry the host namespace identity to the child.
    parser.add_argument('--parent-namespace', default='')
    # Parse the bounded arguments.
    args = parser.parse_args()
    # Handle the isolated child.
    if args.namespace:
        # Require the original namespace identity.
        if not args.parent_namespace:
            # Refuse missing safety evidence.
            fail('Missing parent namespace identity')
        # Run isolated enforcement.
        isolated_test(args.parent_namespace)
        # Report success to the caller.
        return 0
    # Require explicit privilege escalation for namespace creation.
    if os.geteuid() != 0:
        # Fail without attempting any commands.
        fail('Root required for network namespace experiment')
    # Confirm required tools are installed.
    for name in ('unshare', 'ip', 'iptables', 'httpd'):
        # Reject missing dependencies.
        if shutil.which(name) is None:
            # Report the missing executable.
            fail('Missing executable: {}'.format(name))
    # Record the parent namespace.
    parent = os.readlink('/proc/self/ns/net')
    # Start a completely separate network namespace with one child process.
    result = subprocess.run(['unshare', '--net', '--fork', sys.executable,
                             os.path.realpath(__file__), '--namespace',
                             '--parent-namespace', parent], timeout=45)
    # Reject a failed experiment.
    if result.returncode != 0:
        # Preserve the failure exit code.
        fail('Isolated child failed with exit status {}'.format(result.returncode))
    # The namespace and its iptables rule are discarded when its processes exit.
    print('[PASS] Isolated namespace exited; rule discarded', flush=True)
    # Return successful test execution.
    return 0

# Run as a standalone program.
if __name__ == '__main__':
    # Convert known failures into explicit test failures.
    try:
        # Execute the selected mode.
        sys.exit(main())
    # Report expected error classes succinctly.
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        # Write a useful failure diagnostic.
        print('[FAIL] {}'.format(error), file=sys.stderr)
        # Return failure.
        sys.exit(1)

# end of file
