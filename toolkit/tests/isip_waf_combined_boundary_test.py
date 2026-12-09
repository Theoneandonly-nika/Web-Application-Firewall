#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_combined_boundary_test.py
#
# purpose: Rehearse Nginx, Anubis, and Apache with UID-based Apache isolation.
#
# safety: All test processes and firewall rules live in a new network namespace.
#         The script never alters the host firewall or running services.
#         Requires root only for namespace creation and isolated service identities.
#
# limitations: Anubis uses an existing disposable UID, not systemd DynamicUser.
#              Apache serves one synthetic site, not 15 real applications.
#              The host's production firewall and deployment are NOT tested.
#
# revision history:
# 20261107 (NE): initial combined-service namespace rehearsal.
#
# Import command-line support.
import argparse
# Import account information.
import grp
# Import HTTP request utilities.
import urllib.error
import urllib.request
# Import system operations.
import os
# Import user account information.
import pwd
# Import operating-system signals.
import signal
# Import executable discovery.
import shutil
# Import network sockets.
import socket
# Import socket metadata.
import stat
# Import subprocess management.
import subprocess
# Import interpreter details.
import sys
# Import temporary workspace support.
import tempfile
# Import bounded polling.
import time

# Use only loopback endpoints in the disposable network namespace.
HOST = '127.0.0.1'
# Use a documentation-only forged address.
FORGED_IP = '203.0.113.77'
# Define the precise synthetic backend response.
MARKER = b'ISIP_WAF_COMBINED_BOUNDARY_OK'
# Enumerate the previously tested hostnames.
HOSTS = (
    'publisher.example.test',
    'www.research.example.test',
    'research.example.test',
    'www.publisher.example.test',
    'conference.example.test',
    'images.example.test',
    'www.conference.example.test',
    'www.images.example.test',
    'retired.example.test',
    'www.retired.example.test',
    'www.git.example.test',
    'git.example.test',
    'data.example.test',
    'www.data.example.test',
    'admin.example.test'
)

# Convert a failed assertion into a nonzero exit status.
def fail(message):
    # Raise an error handled by the caller.
    raise RuntimeError(message)

# Execute a checked, bounded command without a shell.
def command(args, timeout=12):
    # Capture both command output streams.
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=timeout)
    # Reject failures explicitly.
    if result.returncode:
        # Preserve the useful diagnostic suffix.
        fail('{}: {}'.format(' '.join(args), (result.stdout + result.stderr)[-1800:]))
    # Return stdout for optional inspection.
    return result.stdout

# Allocate an unused port in the current namespace.
def free_port():
    # Ask the kernel to pick an ephemeral port.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        # Bind only to namespace loopback.
        listener.bind((HOST, 0))
        # Return the chosen port.
        return listener.getsockname()[1]

# Write a complete disposable text configuration.
def write(path, content):
    # Write the specified text with a known encoding.
    with open(path, 'w', encoding='utf-8') as output:
        # Store the new contents.
        output.write(content)

# Drop all supplemental groups and acquire a specified primary group.
def identity(uid, gid):
    # Remove inherited root supplementary groups.
    os.setgroups([])
    # Set the process group before its user.
    os.setgid(gid)
    # Permanently drop the child's root identity.
    os.setuid(uid)

# Make an HTTP request using a specified non-root service account.
def probe_as(name, port):
    # Look up the existing service account.
    account = pwd.getpwnam(name)
    # Run a small probe without opening this root-owned script after dropping UID.
    code = ('import socket,sys\n'
            's=socket.socket()\n'
            's.settimeout(2)\n'
            'try:\n'
            ' s.connect(("127.0.0.1",int(sys.argv[1])))\n'
            ' s.sendall(b"GET /index.html HTTP/1.0\\r\\nHost: direct.invalid\\r\\nX-Forwarded-For: 203.0.113.77\\r\\n\\r\\n")\n'
            ' print("CONNECTED")\n'
            'except OSError as e:\n'
            ' print("DENIED:"+str(e))\n'
            'finally:\n'
            ' s.close()\n')
    # Execute using the selected kernel identity.
    result = subprocess.run([sys.executable, '-c', code, str(port)],
                            preexec_fn=lambda: identity(account.pw_uid, account.pw_gid),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=5)
    # Reject an incomplete probe.
    if result.returncode or not result.stdout.strip():
        # Print the actual child error.
        fail('Probe {} failed: {}'.format(name, result.stderr[-500:]))
    # Return the explicit connection outcome.
    return result.stdout.strip()

# Check frontend forwarding and recover the complete response body.
def frontend_request(port, host, forged):
    # Target the disposable front proxy only.
    url = 'http://{}:{}/index.html'.format(HOST, port)
    # Supply the expected hostname.
    headers = {'Host': host, 'User-Agent': 'ISIP-WAF-Integration/1.0'}
    # Include hostile headers only for the spoofing case.
    if forged:
        # Supply a fake forwarded address.
        headers['X-Forwarded-For'] = FORGED_IP
        # Supply a fake real-IP address.
        headers['X-Real-IP'] = FORGED_IP
    # Construct a bounded request.
    request = urllib.request.Request(url, headers=headers)
    # Avoid proxy environment variables that could redirect local probes.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    # Perform the request and record its result.
    try:
        # Open the disposable frontend.
        with opener.open(request, timeout=5) as response:
            # Return status and body.
            return response.getcode(), response.read(4096)
    # Preserve non-success responses for diagnosis.
    except urllib.error.HTTPError as error:
        # Report the actual HTTP error.
        return error.code, error.read(4096)

# Stop only a process group created by this script.
def stop_process(process):
    # Avoid operating on an already reaped process.
    if process.poll() is not None:
        # Nothing remains to signal.
        return
    # Signal the isolated process group.
    try:
        # Ask processes to shut down gracefully.
        os.killpg(process.pid, signal.SIGTERM)
    # Accept a process that already terminated.
    except ProcessLookupError:
        # No action is required.
        pass
    # Bound shutdown duration.
    try:
        # Reap the supervising process.
        process.wait(timeout=5)
    # Escalate only against the test's own group.
    except subprocess.TimeoutExpired:
        # Terminate the test group forcibly.
        os.killpg(process.pid, signal.SIGKILL)
        # Reap the process.
        process.wait(timeout=5)

# Create a self-contained real Apache configuration.
def apache_config(work, port):
    # Use the installed MIME database without copying production configurations.
    mime = next((item for item in ('/etc/mime.types', '/etc/httpd/conf/mime.types')
                 if os.path.isfile(item)), None)
    # Refuse to start Apache without its required MIME database.
    if mime is None:
        # Explain the missing prerequisite.
        fail('Neither supported MIME database exists')
    # Create a web root available to the unprivileged Apache worker.
    document_root = os.path.join(work, 'www')
    # Create its directory with traversal access.
    os.mkdir(document_root, 0o755)
    # Override a restrictive root umask for Apache path traversal.
    os.chmod(document_root, 0o755)
    # Write the exact response marker.
    with open(os.path.join(document_root, 'index.html'), 'wb') as output:
        # Store the fixed content.
        output.write(MARKER)
    # Ensure root umask does not make the page inaccessible.
    os.chmod(os.path.join(document_root, 'index.html'), 0o644)
    # Prepare the dedicated test configuration path.
    path = os.path.join(work, 'httpd.conf')
    # Keep hostname and client attribution in a separate synthetic access log.
    log_format = 'LogFormat "%{Host}i|%a|%{c}a|%>s" wafboundary'
    # Define the minimum installed-module based Apache configuration.
    directives = [
        'ServerRoot "/etc/httpd"',
        'DefaultRuntimeDir "{}"'.format(work),
        'IncludeOptional conf.modules.d/*.conf',
        'ServerName localhost',
        'TypesConfig "{}"'.format(mime),
        'Listen {}:{}'.format(HOST, port),
        'PidFile "{}"'.format(os.path.join(work, 'httpd.pid')),
        'ErrorLog "{}"'.format(os.path.join(work, 'apache-error.log')),
        'LogLevel warn',
        'User apache',
        'Group apache',
        'RemoteIPHeader X-Forwarded-For',
        'RemoteIPTrustedProxy 127.0.0.1',
        log_format,
        'CustomLog "{}" wafboundary'.format(os.path.join(work, 'apache-access.log')),
        'DocumentRoot "{}"'.format(document_root),
        '<Directory "{}">'.format(document_root),
        '  Require all granted',
        '  AllowOverride None',
        '</Directory>'
    ]
    # Write one test-owned configuration.
    write(path, '\n'.join(directives) + '\n')
    # Return its pathname.
    return path

# Write Nginx configuration using only disposable filesystem paths.
def nginx_config(work, port, sock):
    # Allocate all non-root-safe Nginx temporary directories.
    for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
        # Create the disposable destination.
        os.mkdir(os.path.join(work, name), 0o755)
        # Ensure the Nginx worker can traverse its test directories.
        os.chmod(os.path.join(work, name), 0o755)
    # Generate Nginx with a real nginx worker and restricted Unix upstream.
    config = (
        'user nginx;\n'
        'worker_processes 1;\n'
        'pid {w}/nginx.pid;\n'
        'error_log {w}/nginx-error.log notice;\n'
        'events {{ worker_connections 128; }}\n'
        'http {{\n'
        '  access_log {w}/nginx-access.log;\n'
        '  client_body_temp_path {w}/client_body;\n'
        '  proxy_temp_path {w}/proxy;\n'
        '  fastcgi_temp_path {w}/fastcgi;\n'
        '  uwsgi_temp_path {w}/uwsgi;\n'
        '  scgi_temp_path {w}/scgi;\n'
        '  server {{\n'
        '    listen 127.0.0.1:{port};\n'
        '    server_name _;\n'
        '    location / {{\n'
        '      proxy_pass http://unix:{sock}:;\n'
        '      proxy_set_header Host $host;\n'
        '      proxy_set_header X-Real-IP $remote_addr;\n'
        '      proxy_set_header X-Forwarded-For $remote_addr;\n'
        '      proxy_set_header X-Forwarded-Proto $scheme;\n'
        '      proxy_set_header Connection "";\n'
        '    }}\n'
        '  }}\n'
        '}}\n').format(w=work, port=port, sock=sock)
    # Write to a temporary test-only configuration.
    path = os.path.join(work, 'nginx.conf')
    # Store its contents.
    write(path, config)
    # Return its path.
    return path

# Launch an isolated process and preserve its output on disk.
def launch(argv, logpath, env=None, credentials=None):
    # Open a standalone diagnostic file for the child process.
    logfile = open(logpath, 'wb')
    # Configure the optional test account before spawning.
    before = (lambda: identity(*credentials)) if credentials else None
    # Start the service in a dedicated process group.
    try:
        # Launch without accessing production service manager units.
        process = subprocess.Popen(argv, stdout=logfile, stderr=subprocess.STDOUT,
                                   env=env, preexec_fn=before, start_new_session=True)
    # Close the diagnostic file if launching fails.
    finally:
        # The child retains its own output descriptor.
        logfile.close()
    # Return the new process.
    return process

# Wait for a bounded service readiness condition.
def ready(predicate, processes, label):
    # Bound all waits to a fixed deadline.
    deadline = time.monotonic() + 12
    # Poll until ready or failed.
    while time.monotonic() < deadline:
        # Detect premature daemon exits.
        for name, proc in processes:
            # Reject early termination.
            if proc.poll() is not None:
                # Explain which component exited.
                fail('{} exited before {} was ready'.format(name, label))
        # Test the expected readiness condition.
        if predicate():
            # Stop polling on success.
            return
        # Wait briefly before retry.
        time.sleep(0.15)
    # Refuse to continue without readiness.
    fail('{} did not become ready'.format(label))

# Test all services inside a private network namespace.
def isolated(parent_namespace):
    # Read the child's kernel namespace identifier.
    current = os.readlink('/proc/self/ns/net')
    # Ensure namespace-specific firewall operations cannot hit the host.
    if current == parent_namespace or current == os.readlink('/proc/1/ns/net'):
        # Refuse the unsafe operation.
        fail('Refusing to configure the host network namespace')
    # Make only this namespace's loopback interface active.
    command(['ip', 'link', 'set', 'lo', 'up'])
    # Require distinct nginx, apache, and Anubis test identities.
    nginx = pwd.getpwnam('nginx')
    # Resolve the backend worker's identity.
    apache = pwd.getpwnam('apache')
    # Use a separate unprivileged account as the Anubis UID stand-in.
    anubis = pwd.getpwnam('nobody')
    # Refuse ambiguous identity mappings.
    if len(set((nginx.pw_uid, apache.pw_uid, anubis.pw_uid))) != 3:
        # Prevent invalid test results.
        fail('nginx, apache, and nobody must have distinct UIDs')
    # Verify the nginx primary group exists.
    group = grp.getgrnam('nginx').gr_gid
    # Require the expected group relationship.
    if nginx.pw_gid != group:
        # Reject inconsistent group configuration.
        fail('nginx primary group does not match group nginx')
    # Choose temporary ports only within this network namespace.
    apache_port = free_port()
    # Choose another port for Nginx's front listener.
    frontend_port = free_port()
    # Refuse accidental port reuse.
    if apache_port == frontend_port:
        # Prevent self-conflicting services.
        fail('Temporary port allocation collided')
    # Use one disposable workspace for every test-created file.
    with tempfile.TemporaryDirectory(prefix='isip_waf_combined_') as work:
        # Allow service workers to traverse the test root.
        os.chmod(work, 0o755)
        # Put the socket under a dedicated restricted directory.
        socket_directory = os.path.join(work, 'socket')
        # Create the socket directory.
        os.mkdir(socket_directory, 0o750)
        # Grant socket creation to the Anubis stand-in and traversal to Nginx.
        os.chown(socket_directory, anubis.pw_uid, group)
        # Grant Nginx traversal even with a restrictive root umask.
        os.chmod(socket_directory, 0o750)
        # Set a private socket pathname.
        socket_path = os.path.join(socket_directory, 'anubis.sock')
        # Create a synthetic allow policy file.
        policy = os.path.join(work, 'allow.yaml')
        # Avoid challenging the synthetic integration requests.
        write(policy, 'bots:\n  - name: rehearsal-allow\n    action: ALLOW\n    expression: "true"\n')
        # Allow Anubis to read the disposable policy.
        os.chmod(policy, 0o644)
        # Generate a real Apache configuration.
        apache_cfg = apache_config(work, apache_port)
        # Generate a real Nginx Unix-socket configuration.
        nginx_cfg = nginx_config(work, frontend_port, socket_path)
        # Validate Apache before starting any services.
        command(['/usr/sbin/httpd', '-t', '-f', apache_cfg])
        # Validate Nginx using a test-owned error log and prefix.
        command(['nginx', '-t', '-e', os.path.join(work, 'nginx-bootstrap.log'),
                 '-c', nginx_cfg, '-p', work + '/'])
        # Report successful configuration checks.
        print('[PASS] Real Apache and Nginx syntax validated', flush=True)
        # Track only test-created services.
        processes = []
        # Guarantee shutdown of all three services.
        try:
            # Launch Apache with its regular apache worker identity.
            proc = launch(['/usr/sbin/httpd', '-DFOREGROUND', '-f', apache_cfg],
                          os.path.join(work, 'apache-console.log'))
            # Track the Apache supervisor.
            processes.append(('Apache', proc))
            # Wait until Apache is listening locally.
            def apache_up():
                # Test TCP readiness without claiming that HTTP is correct.
                try:
                    # Establish one temporary direct connection.
                    with socket.create_connection((HOST, apache_port), timeout=0.3):
                        # The listener exists.
                        return True
                # Retry while Apache starts.
                except OSError:
                    # The listener is not ready yet.
                    return False
            # Require Apache startup.
            ready(apache_up, processes, 'Apache')
            # Confirm baseline identity access before adding firewall policy.
            for name in ('nginx', 'apache'):
                # Establish a connection as each test account.
                if probe_as(name, apache_port) != 'CONNECTED':
                    # Refuse a meaningless firewall result.
                    fail('Baseline {} could not reach Apache'.format(name))
            # Confirm baseline exposure.
            print('[PASS] Baseline direct Apache access exists before filtering', flush=True)
            # Configure Anubis's own restricted Unix listener.
            env = os.environ.copy()
            # Select Unix-domain socket binding.
            env['BIND_NETWORK'] = 'unix'
            # Set the socket location under the disposable workspace.
            env['BIND'] = socket_path
            # Restrict socket permissions to owner and group.
            env['SOCKET_MODE'] = '0660'
            # Direct Anubis to the disposable Apache backend.
            env['TARGET'] = 'http://{}:{}'.format(HOST, apache_port)
            # Use only the synthetic ALLOW policy.
            env['POLICY_FNAME'] = policy
            # Avoid binding the metrics server to a host port.
            env['METRICS_BIND'] = '127.0.0.1:0'
            # Launch Anubis under a distinct UID with the nginx group.
            proc = launch(['anubis'], os.path.join(work, 'anubis.log'),
                          env=env, credentials=(anubis.pw_uid, group))
            # Track the Anubis process.
            processes.append(('Anubis', proc))
            # Require a real socket node.
            ready(lambda: os.path.exists(socket_path)
                  and stat.S_ISSOCK(os.stat(socket_path).st_mode),
                  processes, 'Anubis socket')
            # Verify the actual socket permission state.
            sockstat = os.stat(socket_path)
            # Reject unexpected group or permissive modes.
            if sockstat.st_uid != anubis.pw_uid or sockstat.st_gid != group or stat.S_IMODE(sockstat.st_mode) != 0o660:
                # Explain the observed mismatch.
                fail('Incorrect Anubis socket owner, group, or mode')
            # Report the real socket permission result.
            print('[PASS] Anubis socket owner distinct from nginx; mode 0660, group nginx', flush=True)
            # Confirm an unrelated apache identity cannot access the socket.
            denial = subprocess.run([sys.executable, '-c',
                                     'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])',
                                     socket_path],
                                    preexec_fn=lambda: identity(apache.pw_uid, apache.pw_gid),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    universal_newlines=True, timeout=4)
            # Require a real permission denial, not any generic failure.
            if denial.returncode == 0 or 'PermissionError' not in denial.stderr:
                # Reject false isolation claims.
                fail('Apache identity socket access not proven denied: {}'.format(denial.stderr[-400:]))
            # Report the kernel denial.
            print('[PASS] Apache identity denied access to Anubis socket', flush=True)
            # Apply UID-based firewall enforcement only inside this netns.
            command(['iptables', '-I', 'OUTPUT', '1', '-o', 'lo', '-d', HOST,
                     '-p', 'tcp', '--dport', str(apache_port), '-m', 'owner',
                     '!', '--uid-owner', str(anubis.pw_uid), '-j', 'REJECT',
                     '--reject-with', 'tcp-reset'])
            # Check that Nginx cannot bypass Anubis directly.
            for name in ('nginx', 'apache'):
                # Attempt a direct Apache connection under each account.
                outcome = probe_as(name, apache_port)
                # Demand TCP-level rejection.
                if not outcome.startswith('DENIED:'):
                    # Report a failed boundary.
                    fail('{} bypassed Anubis into Apache: {}'.format(name, outcome))
            # Report both direct-access denials.
            print('[PASS] nginx and apache identities cannot reach Apache directly', flush=True)
            # Launch root-master Nginx with real nginx worker processes.
            proc = launch(['nginx', '-e', os.path.join(work, 'nginx-bootstrap.log'),
                           '-c', nginx_cfg, '-p', work + '/', '-g', 'daemon off;'],
                          os.path.join(work, 'nginx-console.log'))
            # Track the Nginx process.
            processes.append(('Nginx', proc))
            # Test all 15 hostnames with a bounded readiness retry on first hostname.
            def frontend_up():
                # Check listener connectivity before full HTTP verification.
                try:
                    # Create a local TCP session.
                    with socket.create_connection((HOST, frontend_port), timeout=0.3):
                        # Nginx is accepting connections.
                        return True
                # Retry during startup.
                except OSError:
                    # Nginx is not yet ready.
                    return False
            # Require real Nginx startup.
            ready(frontend_up, processes, 'Nginx')
            # Exercise every approved hostname through both proxies.
            for index, host in enumerate(HOSTS):
                # Perform a genuine end-to-end request.
                status, body = frontend_request(frontend_port, host, True)
                # Reject missing marker or unexpected HTTP responses.
                if status != 200 or body != MARKER:
                    # Identify the failing hostname.
                    fail('Hostname {} failed: HTTP {} body={!r}'.format(host, status, body[:300]))
                # Report one completed integration route.
                print('[PASS] Protected path {:02d}: {}'.format(index + 1, host), flush=True)
            # Read Apache's trusted identity log after request completion.
            with open(os.path.join(work, 'apache-access.log'), 'r', encoding='utf-8') as stream:
                # Collect actual Apache access-log lines.
                access = stream.read()
            # Require one HTTP 200 line for each named host.
            for host in HOSTS:
                # Ensure each forwarded hostname reached the backend.
                if not any(line.startswith(host + '|') and line.endswith('|200')
                           for line in access.splitlines()):
                    # Reject a missing or misrouted hostname.
                    fail('Apache log did not confirm hostname: {}'.format(host))
            # Keep baseline direct-access records out of protected-path assertions.
            protected = [line for line in access.splitlines()
                         if line.split('|', 1)[0] in HOSTS]
            # Reject forged identities in any protected Nginx-Anubis request.
            if any(FORGED_IP in line for line in protected):
                # Show only the protected record that proves the failure.
                fail('Forged client IP in protected Apache log: {}'.format(
                    next(line for line in protected if FORGED_IP in line)))
            # Require exactly one successful protected request per hostname.
            if len(protected) != len(HOSTS):
                # Reject missing or unexpected protected access records.
                fail('Expected {} protected records; found {}'.format(
                    len(HOSTS), len(protected)))
            # Confirm baseline exposure is not mistaken for protected traffic.
            print('[PASS] 15 protected Apache log records contain no forged IP', flush=True)
            # Explain why systemd DynamicUser remains separate.
            print('[BLOCKED] DynamicUser service lifecycle not combined in this namespace test', flush=True)
            # Explain production limitations.
            print('[BLOCKED] Production firewall, TLS, applications and Fail2Ban untested', flush=True)
            # Report successful combined experimental enforcement.
            print('[PASS] Combined real Nginx, Anubis and Apache boundary rehearsal completed', flush=True)
        # Display disposable daemon logs before their workspace is deleted on failure.
        except Exception:
            # Examine only logs created for this one test run.
            for name in ('apache-error.log', 'apache-console.log', 'anubis.log',
                         'nginx-error.log', 'nginx-console.log', 'nginx-bootstrap.log'):
                # Construct the pathname inside the disposable workspace.
                logpath = os.path.join(work, name)
                # Skip absent logs without masking the original failure.
                if not os.path.isfile(logpath):
                    # Continue to the next available diagnostic.
                    continue
                # Read a bounded suffix of each diagnostic file.
                with open(logpath, 'rb') as stream:
                    # Keep only the final relevant messages.
                    tail = stream.read()[-1800:]
                # Print the diagnostic with the original error preserved.
                if tail:
                    # Display the observed service output.
                    print('[INFO] {}: {}'.format(name, tail.decode('utf-8', 'replace')),
                          file=sys.stderr, flush=True)
            # Preserve the original failed-test status.
            raise
        # Stop all test-owned processes before removing their workspace.
        finally:
            # Stop services in reverse dependency order.
            for label, proc in reversed(processes):
                # Stop only the process group started by this script.
                stop_process(proc)
            # Confirm process cleanup before removing the workspace.
            print('[PASS] All disposable service supervisors stopped', flush=True)

# Select safe parent launch or the isolated child.
def main():
    # Define documented arguments for namespace delegation.
    parser = argparse.ArgumentParser()
    # Mark the private child explicitly.
    parser.add_argument('--namespace', action='store_true')
    # Receive the original namespace inode token.
    parser.add_argument('--parent-namespace', default='')
    # Parse arguments without shell evaluation.
    args = parser.parse_args()
    # Run only under the isolated child marker.
    if args.namespace:
        # Reject a missing host namespace reference.
        if not args.parent_namespace:
            # Refuse an unverified namespace.
            fail('Missing parent namespace identity')
        # Run the isolated integration test.
        isolated(args.parent_namespace)
        # Return a completed-test status.
        return 0
    # Require privileges for isolated namespaces and child identities.
    if os.geteuid() != 0:
        # Reject non-root launches without side effects.
        fail('Run the reviewed test with sudo')
    # Verify toolchain requirements first.
    for executable in ('unshare', 'ip', 'iptables', 'nginx', 'anubis', 'httpd'):
        # Reject missing binaries.
        if shutil.which(executable) is None:
            # Identify the missing command.
            fail('Missing required executable: {}'.format(executable))
    # Preserve the current network namespace identifier.
    parent = os.readlink('/proc/self/ns/net')
    # Spawn a disposable network namespace with a bounded runtime.
    result = subprocess.run(['unshare', '--net', '--fork', sys.executable,
                             os.path.realpath(__file__), '--namespace',
                             '--parent-namespace', parent], timeout=95)
    # Require a successful isolated child.
    if result.returncode:
        # Report the real child exit code.
        fail('Isolated test exited with status {}'.format(result.returncode))
    # Confirm namespace rule disposal.
    print('[PASS] Namespace exited; isolated firewall discarded', flush=True)
    # Return success.
    return 0

# Run this script from its command-line entry point.
if __name__ == '__main__':
    # Turn expected errors into a nonzero process exit code.
    try:
        # Execute the selected mode.
        sys.exit(main())
    # Report expected failures without hiding the reason.
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        # Report the diagnostic.
        print('[FAIL] {}'.format(error), file=sys.stderr, flush=True)
        # Exit unsuccessfully.
        sys.exit(1)

# end of file
