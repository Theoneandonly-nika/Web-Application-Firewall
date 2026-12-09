#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_fail2ban_enforcement_test.py
#
# purpose: Verify isolated Fail2Ban ban, packet rejection, and unban.
#
# safety: Requires root to create a fresh network namespace. All
# firewall commands execute only in that namespace. Uses a separate
# Fail2Ban socket, configuration, log, and PID file. Never contacts
# the production Fail2Ban socket or modifies host firewall rules.
#
# limitation: Uses Fail2Ban's explicit banip and unbanip interface.
# Automatic abuse-event detection and production integration are untested.
#
# revision history:
# 20261107 (NE): initial namespace-isolated Fail2Ban enforcement test.
#
# Import standard-library modules.
import http.server
# Import filesystem functions.
import os
# Import command discovery.
import shutil
# Import network sockets.
import socket
# Import subprocess controls.
import subprocess
# Import interpreter controls.
import sys
# Import temporary workspaces.
import tempfile
# Import HTTP server threading.
import threading
# Import bounded retry delays.
import time

# Use a documentation-only test client inside the namespace.
CLIENT_IP = '127.0.0.2'
# Use a loopback-only test backend.
SERVER_IP = '127.0.0.1'
# Configure one isolated Fail2Ban jail.
JAIL = 'isip-waf-probe'
# Require a recognizable HTTP response.
MARKER = b'ISIP_WAF_FAIL2BAN_ISOLATED_OK'

# Report a failed security assertion.
def fail(message):
    # Stop the test with a clearly identified failure.
    raise RuntimeError(message)

# Execute a bounded system command.
def run(args, timeout=12, check=True):
    # Execute without a shell and capture diagnostics.
    result = subprocess.run(args, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True,
                            timeout=timeout)
    # Reject failures when the caller expects success.
    if check and result.returncode:
        # Preserve the command and diagnostic output.
        fail('Command failed: {}\n{}'.format(' '.join(args),
             (result.stdout + result.stderr)[-2500:]))
    # Return the completed process.
    return result

# Save a UTF-8 configuration file with restrictive permissions.
def write(path, content):
    # Write complete text atomically within the private work directory.
    with open(path, 'w') as stream:
        # Persist configuration text.
        stream.write(content)
    # Restrict read and write access to the current root user.
    os.chmod(path, 0o600)

# Create an HTTP server that reveals successful TCP connectivity.
class Handler(http.server.BaseHTTPRequestHandler):
    # Handle a test request.
    def do_GET(self):
        # Return a response only after TCP access succeeds.
        self.send_response(200)
        # Specify the response size.
        self.send_header('Content-Length', str(len(MARKER)))
        # Finish the response headers.
        self.end_headers()
        # Deliver the recognizable response body.
        self.wfile.write(MARKER)

    # Suppress routine per-request server logs.
    def log_message(self, format_string, *args):
        # Avoid duplicating test status output.
        return

# Exercise TCP connectivity from a separate loopback source address.
def connect(port):
    # Create a fresh TCP socket with a short timeout.
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Bound potentially blocked connections.
    client.settimeout(1.5)
    # Always close the test connection.
    try:
        # Bind specifically to the disposable test client address.
        client.bind((CLIENT_IP, 0))
        # Connect to the disposable HTTP backend.
        client.connect((SERVER_IP, port))
        # Submit a valid HTTP request.
        client.sendall(b'GET / HTTP/1.0\r\nHost: test.invalid\r\n\r\n')
        # Collect the complete short HTTP reply.
        chunks = []
        # Read until the server closes the connection.
        while True:
            # Receive the next fragment.
            part = client.recv(4096)
            # Stop after end of stream.
            if not part:
                # Leave the receive loop.
                break
            # Preserve the response fragment.
            chunks.append(part)
        # Combine the received fragments.
        response = b''.join(chunks)
        # Require the genuine backend marker.
        return b'200 OK' in response and MARKER in response
    # Treat a rejected TCP connection as a failed reachability check.
    except (OSError, socket.timeout):
        # No protected backend response was received.
        return False
    # Release the socket in every case.
    finally:
        # Close the client socket.
        client.close()

# Wait for the expected network reachability state.
def wait_connection(port, expected):
    # Allow time for Fail2Ban's firewall action to run.
    for attempt in range(24):
        # Check whether the backend is reachable.
        if connect(port) == expected:
            # Return immediately when the assertion holds.
            return True
        # Avoid busy waiting.
        time.sleep(0.2)
    # Report a persistent mismatch.
    return False

# Create an isolated Fail2Ban configuration tree.
def configure(work, port):
    # Prepare local filter definitions.
    os.mkdir(os.path.join(work, 'filter.d'), 0o700)
    # Prepare local action definitions.
    os.mkdir(os.path.join(work, 'action.d'), 0o700)
    # Identify the control socket.
    control = os.path.join(work, 'fail2ban.sock')
    # Identify the daemon PID file.
    pidfile = os.path.join(work, 'fail2ban.pid')
    # Identify the private diagnostic log.
    log = os.path.join(work, 'fail2ban.log')
    # Identify the unused jail log.
    events = os.path.join(work, 'events.log')
    # Create a local empty log for the enabled jail.
    write(events, '')
    # Use no persistent ban database and no production paths.
    write(os.path.join(work, 'fail2ban.conf'),
          '[Definition]\nloglevel = INFO\nlogtarget = {}\n'
          'socket = {}\npidfile = {}\ndbfile = None\n'
          'allowipv6 = no\n'.format(log, control, pidfile))
    # Define a minimal test-only event filter.
    write(os.path.join(work, 'filter.d', 'waf-probe.conf'),
          '[Definition]\nfailregex = ^WAFCTL_ABUSE source=<HOST>$\n'
          'ignoreregex =\n')
    # Use one exact-port INPUT rule per explicitly banned address.
    action = ('[Definition]\n'
              'actionstart =\n'
              'actionstop =\n'
              'actioncheck =\n'
              'actionban = /usr/sbin/iptables -w -I INPUT 1 -s <ip> '
              '-d {host} -p tcp --dport {port} -j REJECT\n'
              'actionunban = /usr/sbin/iptables -w -D INPUT -s <ip> '
              '-d {host} -p tcp --dport {port} -j REJECT\n').format(
                  host=SERVER_IP, port=port)
    # Save the namespace-scoped firewall action.
    write(os.path.join(work, 'action.d', 'waf-probe.conf'), action)
    # Enable only the experimental jail.
    jail = ('[DEFAULT]\nbackend = polling\n'
            'bantime = 600\nfindtime = 600\nmaxretry = 1\n'
            '[{}]\nenabled = true\nfilter = waf-probe\n'
            'logpath = {}\naction = waf-probe\n').format(JAIL, events)
    # Save the private jail configuration.
    write(os.path.join(work, 'jail.conf'), jail)
    # Return the private connection parameters.
    return control, pidfile, log

# Perform all firewall and Fail2Ban operations in the new namespace.
def namespace_main():
    # Read the executing process network namespace.
    current = os.readlink('/proc/self/ns/net')
    # Read the production host network namespace.
    host = os.readlink('/proc/1/ns/net')
    # Refuse any firewall work in the host namespace.
    if current == host:
        fail('Refusing Fail2Ban firewall operations in host namespace')
    # Bring up loopback only inside the new network namespace.
    run(['/usr/sbin/ip', 'link', 'set', 'lo', 'up'])
    # Allocate a private workspace destroyed after the test.
    with tempfile.TemporaryDirectory(prefix='isip_waf_fail2ban_') as work:
        # Require private workspace permissions.
        os.chmod(work, 0o700)
        # Start a disposable HTTP backend on a kernel-assigned port.
        server = http.server.HTTPServer((SERVER_IP, 0), Handler)
        # Obtain the bound ephemeral TCP port.
        port = server.server_address[1]
        # Process requests concurrently with the test.
        thread = threading.Thread(target=server.serve_forever)
        # Prevent a thread from holding the process open after failure.
        thread.daemon = True
        # Start serving requests.
        thread.start()
        # Track whether a private Fail2Ban instance was started.
        started = False
        # Track the private control socket and cleanup result.
        control = None
        # Store errors when stopping the private daemon.
        cleanup_error = None
        # Always stop the daemon and server before deleting files.
        try:
            # Verify the baseline client can reach the backend.
            if not wait_connection(port, True):
                # Fail before modifying any firewall state.
                fail('Baseline test client cannot reach disposable backend')
            # Report the pre-ban result.
            print('[PASS] Baseline client reached disposable HTTP backend', flush=True)
            # Write standalone Fail2Ban configuration files.
            control, pidfile, log = configure(work, port)
            # Build commands that target only the private control socket.
            base = ['/usr/bin/fail2ban-client', '-c', work, '-s', control,
                    '-p', pidfile]
            # Check the isolated configuration before starting its daemon.
            run(base + ['-t'])
            # Start the isolated Fail2Ban instance.
            run(base + ['start'], timeout=30)
            # Mark the private daemon as started.
            started = True
            # Confirm the new jail is available.
            run(base + ['status', JAIL])
            # Trigger a real ban through Fail2Ban's own control interface.
            run(base + ['set', JAIL, 'banip', CLIENT_IP])
            # Verify that the firewall action actually blocks TCP access.
            if not wait_connection(port, False):
                # Do not mistake a recorded ban for packet enforcement.
                fail('Fail2Ban ban did not block test-client TCP access')
            # Check the installed firewall rule independently.
            rule = run(['/usr/sbin/iptables', '-w', '-C', 'INPUT', '-s', CLIENT_IP,
                        '-d', SERVER_IP, '-p', 'tcp', '--dport', str(port),
                        '-j', 'REJECT'], check=False)
            # Fail when the expected rule was not installed.
            if rule.returncode:
                # Report a rule-checking failure.
                fail('Ban blocked connectivity but expected rule is absent')
            # Report real packet enforcement.
            print('[PASS] Fail2Ban ban installed rule and blocked TCP', flush=True)
            # Remove the ban using the isolated Fail2Ban instance.
            run(base + ['set', JAIL, 'unbanip', CLIENT_IP])
            # Require restored connectivity.
            if not wait_connection(port, True):
                # Reject incomplete recovery.
                fail('Fail2Ban unban did not restore connectivity')
            # Require removal of the exact firewall rule.
            rule = run(['/usr/sbin/iptables', '-w', '-C', 'INPUT', '-s', CLIENT_IP,
                        '-d', SERVER_IP, '-p', 'tcp', '--dport', str(port),
                        '-j', 'REJECT'], check=False)
            # Reject leftover firewall enforcement after unban.
            if rule.returncode == 0:
                # Report incomplete unban behavior.
                fail('Firewall ban rule remained after unban')
            # Report successful recovery.
            print('[PASS] Fail2Ban unban removed rule and restored TCP', flush=True)
            # Explicitly distinguish this from automatic log detection.
            print('[BLOCKED] Automatic trusted-event ban not tested', flush=True)
            # Explicitly exclude production integration.
            print('[BLOCKED] Production WAFctl jail and host firewall not tested', flush=True)
            # Mark successful isolated enforcement.
            print('[PASS] Isolated Fail2Ban enforcement rehearsal complete', flush=True)
            # Return successful execution.
            return 0
        # Stop the private services regardless of test outcome.
        finally:
            # Stop Fail2Ban only through the unique test socket.
            if started:
                # Avoid reaching any production Fail2Ban instance.
                stopped = run(base + ['stop'], timeout=15, check=False)
                # Report cleanup failure instead of claiming success.
                if stopped.returncode:
                    # Preserve the private daemon for diagnosis rather than hide it.
                    cleanup_error = 'Private Fail2Ban stop failed: {}'.format(
                        (stopped.stdout + stopped.stderr)[-1200:])
                    # Display a warning even if the main test failed.
                    print('[FAIL] ' + cleanup_error, flush=True)
                # Otherwise confirm the private daemon was stopped.
                else:
                    # Report controlled daemon teardown.
                    print('[PASS] Isolated Fail2Ban stopped', flush=True)
            # Request the HTTP server's shutdown.
            server.shutdown()
            # Close its listening socket.
            server.server_close()
            # Join the worker thread for a bounded duration.
            thread.join(timeout=3)
            # Do not claim successful teardown when the daemon did not stop.
            if cleanup_error is not None:
                # Fail the entire test on incomplete teardown.
                fail(cleanup_error)

# Enter a fresh namespace without touching the host firewall.
def main():
    # Recognize the internal namespace child mode.
    if len(sys.argv) == 2 and sys.argv[1] == '--namespace-child':
        # Run the entire enforcement rehearsal inside the namespace.
        return namespace_main()
    # Require root so namespace creation and firewall actions are possible.
    if os.geteuid() != 0:
        # Do not try to change the host network without privileges.
        fail('Run with sudo after reviewing the file')
    # Check required executables before starting the test.
    for program in ('unshare', 'ip', 'iptables', 'fail2ban-client'):
        # Reject missing tools with a readable message.
        if shutil.which(program) is None:
            # Report the absent dependency.
            fail('Required executable not installed: ' + program)
    # Spawn a subprocess in a new network namespace.
    result = run(['/usr/bin/unshare', '--net', '--', sys.executable,
                  os.path.realpath(__file__), '--namespace-child'],
                 timeout=90, check=False)
    # Forward the output produced by the isolated child.
    if result.stdout:
        # Display the assertions to the operator.
        print(result.stdout, end='')
    # Forward failure diagnostics separately.
    if result.stderr:
        # Show only the relevant diagnostic suffix.
        print(result.stderr[-3000:], file=sys.stderr)
    # Treat any child failure as a failed experiment.
    if result.returncode:
        # Never report a namespace test failure as a pass.
        fail('Isolated Fail2Ban test exited with status {}'.format(result.returncode))
    # Confirm namespace teardown after successful completion.
    print('[PASS] Namespace exited; isolated firewall discarded')
    # Return success.
    return 0

# Run the script from the command line.
if __name__ == '__main__':
    # Report exceptions and return a nonzero exit status.
    try:
        # Execute the appropriate mode.
        sys.exit(main())
    # Handle bounded subprocess failures and application errors.
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        # Show a concise, actionable failure message.
        print('[FAIL] {}'.format(error), file=sys.stderr)
        # Exit unsuccessfully.
        sys.exit(1)

# end of file
