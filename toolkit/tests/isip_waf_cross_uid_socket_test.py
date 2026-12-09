#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_cross_uid_socket_test.py
#
# purpose: Verify cross-UID Unix socket access using existing service accounts.
#
# safety: Requires root for temporary credential switching only.
#         Does not modify accounts, services, firewall, or production files.
#         Uses a disposable root-owned socket in /tmp and removes it.
#         This is a kernel permission rehearsal, not real Anubis validation.
#
# revision history:
# 20261106 (NE): initial cross-UID socket authorization rehearsal.
#
# Import standard libraries.
import errno
import grp
import json
import multiprocessing
import os
import pwd
import socket
import sys
import tempfile

# Identify the expected proxy worker group.
AUTHORIZED_GROUP = 'nginx'
# Identify the account expected to have access.
AUTHORIZED_USER = 'nginx'
# Identify a separate untrusted local account.
UNAUTHORIZED_USER = 'apache'
# Specify restricted socket permissions.
SOCKET_MODE = 0o660
# Specify directory traversal without listing or writing.
DIRECTORY_MODE = 0o711
# Set the socket request timeout.
CONNECT_TIMEOUT = 2.0

# Handle accepted connections in a separate disposable process.
def serve(listener, stop_event):
    # Limit waits so shutdown is timely.
    listener.settimeout(0.2)
    # Process incoming connections until parent requests shutdown.
    while not stop_event.is_set():
        # Wait for one client connection.
        try:
            # Accept an incoming connection.
            connection, address = listener.accept()
        # Continue after a periodic timeout.
        except socket.timeout:
            # Check for shutdown again.
            continue
        # Stop if the listener unexpectedly closes.
        except OSError:
            # Exit the service loop.
            break
        # Return an unmistakable marker from the test server.
        with connection:
            # Send a single fixed response.
            connection.sendall(b'ISIP_WAF_SOCKET_OK')

# Probe under another actual Linux account using a forked process.
def probe_as(account, path):
    # Create a one-way pipe to return the child result.
    read_fd, write_fd = os.pipe()
    # Create a child without modifying the parent credentials.
    pid = os.fork()
    # Execute the connection attempt inside the child.
    if pid == 0:
        # Close the child-side unused read descriptor.
        os.close(read_fd)
        # Prepare a result for the parent process.
        result = {'account': account.pw_name, 'connected': False, 'errno': None}
        # Attempt to drop all elevated privileges before connecting.
        try:
            # Remove inherited supplementary groups.
            os.setgroups([])
            # Select the account's primary group.
            os.setgid(account.pw_gid)
            # Select the account's effective and real user identity.
            os.setuid(account.pw_uid)
            # Record the kernel identity used by this probe.
            result['uid'] = os.geteuid()
            # Connect as the selected service account.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                # Bound the connection attempt.
                client.settimeout(CONNECT_TIMEOUT)
                # Attempt access to the root-owned test socket.
                client.connect(path)
                # Read the fixed server response.
                response = client.recv(64)
                # Accept only the expected response marker.
                result['connected'] = response == b'ISIP_WAF_SOCKET_OK'
        # Capture expected access-denied and unexpected socket errors.
        except OSError as error:
            # Retain the actual errno for validation.
            result['errno'] = error.errno
            # Retain the error detail for diagnosis.
            result['error'] = str(error)
        # Report child results even after a failed connection.
        finally:
            # Serialize the result in a bounded message.
            payload = json.dumps(result).encode('utf-8')
            # Write the result to the parent.
            os.write(write_fd, payload)
            # Close the completed pipe.
            os.close(write_fd)
            # Exit immediately without invoking parent cleanup handlers.
            os._exit(0)
    # Close the parent-side unused write descriptor.
    os.close(write_fd)
    # Accumulate the short structured response.
    data = b''
    # Read until the child closes its descriptor.
    while True:
        # Read the next message chunk.
        chunk = os.read(read_fd, 4096)
        # Stop on end-of-file.
        if not chunk:
            # Exit the read loop.
            break
        # Preserve the received bytes.
        data += chunk
    # Close the parent pipe descriptor.
    os.close(read_fd)
    # Collect the child to avoid leaving a zombie process.
    _, status = os.waitpid(pid, 0)
    # Reject abnormal child termination.
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0 or not data:
        # Abort with an explicit failure.
        raise RuntimeError('Credential probe exited unexpectedly for ' + account.pw_name)
    # Return the child's recorded result.
    return json.loads(data.decode('utf-8'))

# Run a disposable cross-UID kernel permission rehearsal.
def main():
    # Require the Linux kernel's Unix pathname socket behavior.
    if not sys.platform.startswith('linux'):
        # Report an unsupported platform.
        print('[BLOCKED] Linux is required')
        # Exit without claiming a security pass.
        return 2
    # Require privileges to switch to existing system accounts.
    if os.geteuid() != 0:
        # Explain why the test cannot prove cross-UID denial yet.
        print('[BLOCKED] Cross-UID test requires controlled root execution')
        # Exit without claiming a security pass.
        return 2
    # Resolve the existing authorized account, group, and denied account.
    try:
        # Look up the proxy worker group.
        group = grp.getgrnam(AUTHORIZED_GROUP)
        # Look up the proxy worker account.
        authorized = pwd.getpwnam(AUTHORIZED_USER)
        # Look up the distinct account used for denial testing.
        unauthorized = pwd.getpwnam(UNAUTHORIZED_USER)
    # Block safely if the required accounts do not exist.
    except KeyError as error:
        # Report the missing system identity.
        print('[BLOCKED] Missing service identity: {}'.format(error))
        # Exit without asserting isolation.
        return 2
    # Verify that the two probe accounts have different UIDs.
    if authorized.pw_uid == unauthorized.pw_uid:
        # A shared UID cannot prove cross-account isolation.
        print('[BLOCKED] Probe accounts share the same UID')
        # Exit without asserting isolation.
        return 2
    # Verify that the permitted user belongs to the permitted group.
    if group.gr_gid not in os.getgrouplist(authorized.pw_name, authorized.pw_gid):
        # Report an unexpected service account mapping.
        print('[BLOCKED] nginx account is not a member of nginx group')
        # Exit without asserting isolation.
        return 2
    # Ensure the denied account is not accidentally authorized.
    if group.gr_gid in os.getgrouplist(unauthorized.pw_name, unauthorized.pw_gid):
        # Refuse an invalid negative-control test.
        print('[BLOCKED] apache account belongs to the authorized nginx group')
        # Exit without asserting isolation.
        return 2
    # Create a disposable private workspace.
    with tempfile.TemporaryDirectory(prefix='isip_waf_cross_uid_') as directory:
        # Allow pathname traversal but prevent listing and modifications.
        os.chmod(directory, DIRECTORY_MODE)
        # Locate the Unix-domain socket inside the temporary directory.
        path = os.path.join(directory, 'backend.sock')
        # Open a real Unix-stream listening socket.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            # Bind to the disposable pathname.
            listener.bind(path)
            # Grant the authorized group ownership of the socket.
            os.chown(path, 0, group.gr_gid)
            # Allow the owner and nginx group, but deny others.
            os.chmod(path, SOCKET_MODE)
            # Accept incoming client connections.
            listener.listen(4)
            # Create a shared shutdown signal.
            stop_event = multiprocessing.Event()
            # Launch a disposable connection responder.
            server = multiprocessing.Process(target=serve, args=(listener, stop_event))
            # Start the server before testing credentials.
            server.start()
            # Guarantee server teardown after both probes.
            try:
                # Test connectivity with the authorized nginx identity.
                allowed = probe_as(authorized, path)
                # Test denial with the separate apache identity.
                denied = probe_as(unauthorized, path)
                # Report the verified socket metadata.
                print('[INFO] Socket owner=root group={} mode=0660'.format(AUTHORIZED_GROUP))
                # Require the authorized account to receive the marker.
                if allowed.get('uid') != authorized.pw_uid or not allowed['connected']:
                    # Record a true authorization failure.
                    print('[FAIL] nginx could not access the restricted socket: {}'.format(allowed))
                    # Return a failing test status.
                    return 1
                # Confirm positive control success.
                print('[PASS] nginx UID {} connected to restricted socket'.format(authorized.pw_uid))
                # Reject unexpected access by the unauthorized identity.
                if denied.get('uid') != unauthorized.pw_uid:
                    # Report failure to establish the expected identity.
                    print('[FAIL] apache credential switch not verified: {}'.format(denied))
                    # Return a failing test status.
                    return 1
                # Require kernel denial of the unauthorized account.
                if denied.get('connected') or denied.get('errno') not in (errno.EACCES, errno.EPERM):
                    # Report the failed negative control.
                    print('[FAIL] apache was not denied as expected: {}'.format(denied))
                    # Return a failing test status.
                    return 1
                # Report that distinct UIDs had different access results.
                print('[PASS] apache UID {} denied by socket permissions'.format(unauthorized.pw_uid))
                # State what the experiment does not establish.
                print('[BLOCKED] Real Anubis DynamicUser socket ownership not tested')
                # State the independent Apache transport risk.
                print('[BLOCKED] Direct Apache TCP bypass still unmitigated')
                # State that application integration is not exercised here.
                print('[BLOCKED] 15-domain application integration not exercised in this test')
                # Report successful kernel permission rehearsal only.
                print('[PASS] Cross-UID Unix socket kernel authorization rehearsal completed')
                # Return a successful test result.
                return 0
            # Always stop the disposable server.
            finally:
                # Signal that the server should exit.
                stop_event.set()
                # Wait briefly for the process to exit.
                server.join(timeout=3)
                # Force-stop only the owned disposable process if needed.
                if server.is_alive():
                    # Terminate the test-only responder.
                    server.terminate()
                    # Reap the disposable responder.
                    server.join(timeout=3)
    # The temporary directory is deleted on context-manager exit.

# Run the isolated test when called as a script.
if __name__ == '__main__':
    # Convert unexpected errors into explicit test failures.
    try:
        # Exit with the reported security-test outcome.
        sys.exit(main())
    # Report environmental failures without hiding them.
    except (OSError, RuntimeError, ValueError) as error:
        # Print the exception and fail closed.
        print('[FAIL] {}'.format(error))
        # Exit nonzero.
        sys.exit(1)

# end of file
