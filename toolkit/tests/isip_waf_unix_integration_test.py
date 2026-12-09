#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_unix_integration_test.py
#
# purpose: Exercise disposable Nginx -> Anubis Unix socket -> HTTP backend.
#
# safety: Run as an ordinary user; never modify production configurations.
#
# revision history:
# 20261106 (NE): Add non-root, actual-service Unix socket integration test.
#
# Import the standard libraries needed by the rehearsal.
import http.server
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

# Define the complete previously tested hostname inventory.
HOSTS = (
    'publisher.example.test', 'www.research.example.test',
    'research.example.test', 'www.publisher.example.test',
    'conference.example.test', 'images.example.test',
    'www.conference.example.test', 'www.images.example.test',
    'retired.example.test', 'www.retired.example.test',
    'www.git.example.test', 'git.example.test',
    'data.example.test', 'www.data.example.test', 'admin.example.test'
)

# Set a safe, distinct marker for the forged forwarding-header probe.
FORGED_IP = '203.0.113.77'

# Record backend requests for independent verification.
REQUESTS = []

# Define a temporary backend that echoes an exact marker.
class Handler(http.server.BaseHTTPRequestHandler):
    # Reply to GET requests and record received headers.
    def do_GET(self):
        # Record the request path and incoming forwarded headers.
        REQUESTS.append((self.path, self.headers.get('Host', ''),
                         self.headers.get('X-Forwarded-For', ''),
                         self.headers.get('X-Real-IP', '')))
        # Produce a deterministic backend response.
        data = b'ISIP_WAF_UNIX_REHEARSAL_OK'
        # Send HTTP headers.
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        # Send the response body.
        self.wfile.write(data)

    # Suppress individual backend access messages.
    def log_message(self, format_string, *args):
        # The parent test reports aggregate results instead.
        return

# Allocate a loopback port without a fixed or production port number.
def free_port():
    # Create a temporary TCP socket for kernel port allocation.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        # Bind on loopback only.
        listener.bind(('127.0.0.1', 0))
        # Return the selected ephemeral port.
        return listener.getsockname()[1]

# Write text configuration files inside a private temporary directory.
def write_file(path, content):
    # Create the file with a well-defined encoding.
    with open(str(path), 'w', encoding='utf-8') as stream:
        # Write the complete configuration.
        stream.write(content)

# Check both daemons while waiting for the Unix listener.
def wait_for_socket(path, processes, timeout):
    # Record the deadline for a bounded wait.
    deadline = time.monotonic() + timeout
    # Continue only until the deadline.
    while time.monotonic() < deadline:
        # Fail if a required daemon has terminated.
        for label, process in processes:
            # Detect a premature process exit.
            if process.poll() is not None:
                # Explain which component exited.
                raise RuntimeError('{} exited with code {}'.format(label, process.returncode))
        # Accept a socket only when it is an actual Unix socket.
        if path.exists() and stat.S_ISSOCK(path.stat().st_mode):
            # The socket was created by the test Anubis process.
            return
        # Avoid a busy-wait loop.
        time.sleep(0.15)
    # Report failure rather than claiming the service became ready.
    raise RuntimeError('Anubis did not create its Unix socket')

# Request a hostname through the local Nginx frontend.
def request(frontend_port, host, number, forged):
    # Construct a unique test URL.
    url = 'http://127.0.0.1:{}/?waf_unix_test={}'.format(frontend_port, number)
    # Prepare the request with the target virtual hostname.
    headers = {'Host': host, 'User-Agent': 'ISIP-WAF-test/1.0'}
    # Optionally inject two deliberately false client-address headers.
    if forged:
        # Include the untrusted X-Forwarded-For value.
        headers['X-Forwarded-For'] = FORGED_IP
        # Include the untrusted X-Real-IP value.
        headers['X-Real-IP'] = FORGED_IP
    # Create the HTTP request.
    req = urllib.request.Request(url, headers=headers)
    # Perform the local request with a fixed timeout and no HTTP proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    # Read the answer or preserve an HTTP error for diagnostics.
    try:
        # Send the request to Nginx.
        with opener.open(req, timeout=4) as response:
            # Return the HTTP code and response body.
            return response.getcode(), response.read()
    # Capture a non-200 response rather than disguising it as a network error.
    except urllib.error.HTTPError as error:
        # Return the error response for interpretation.
        return error.code, error.read()

# Stop only processes launched by this test.
def stop_process(process):
    # Ignore processes already exited.
    if process.poll() is not None:
        # No further action is required.
        return
    # Ask the process to stop cleanly.
    process.terminate()
    # Limit shutdown latency.
    try:
        # Wait for normal process exit.
        process.wait(timeout=5)
    # Handle a daemon that ignores termination.
    except subprocess.TimeoutExpired:
        # Force termination of this test-owned process.
        process.kill()
        # Reap the process.
        process.wait(timeout=5)

# Run the complete disposable integration test.
def main():
    # Avoid executing a service rehearsal as root.
    if os.geteuid() == 0:
        # Report the privileged-execution safety guard.
        raise RuntimeError('Run this test as an ordinary user, not root')
    # Find the installed real daemons.
    nginx = shutil.which('nginx')
    anubis = shutil.which('anubis')
    # Require both programs before creating processes.
    if not nginx or not anubis:
        # Identify the missing prerequisite.
        raise RuntimeError('Both nginx and anubis must be on PATH')
    # Create a private disposable workspace.
    with tempfile.TemporaryDirectory(prefix='isip_waf_unix_') as workspace:
        # Convert the workspace to a path object.
        work = Path(workspace)
        # Require exclusive traversal to this user.
        os.chmod(str(work), 0o700)
        # Define all generated test paths.
        socket_path = work / 'anubis.sock'
        policy = work / 'allow.yaml'
        config = work / 'nginx.conf'
        nginx_log = work / 'nginx.log'
        # Keep Nginx temporary files inside the disposable workspace.
        temp_paths = ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi')
        # Create the required runtime directories.
        for name in temp_paths:
            # Restrict directory access to the current user.
            (work / name).mkdir(mode=0o700)
        anubis_log = work / 'anubis.log'
        # Choose a free frontend port for this temporary run.
        frontend_port = free_port()
        # Start the synthetic backend on a kernel-assigned loopback port.
        backend = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        # Obtain the actual backend port.
        backend_port = backend.server_address[1]
        # Start the backend server thread.
        thread = threading.Thread(target=backend.serve_forever)
        # Ensure the thread cannot prevent interpreter exit.
        thread.daemon = True
        # Start responding to backend HTTP requests.
        thread.start()
        # Track only processes started in this workspace.
        processes = []
        # Open log files for both daemons.
        with open(str(nginx_log), 'wb') as nlog, open(str(anubis_log), 'wb') as alog:
            # Always shut down all test resources.
            try:
                # Generate a permissive policy for the transport test only.
                write_file(policy, 'bots:\n  - name: rehearsal-allow\n    action: ALLOW\n    expression: "true"\n')
                # Define the Unix-socket reverse-proxy configuration.
                nginx_config = (
                    'worker_processes 1;\n'
                    'pid {work}/nginx.pid;\n'
                    'error_log {work}/nginx-error.log notice;\n'
                    'events {{ worker_connections 128; }}\n'
                    'http {{\n'
                    '  access_log {work}/nginx-access.log;\n'
                    '  client_body_temp_path {work}/client_body;\n'
                    '  proxy_temp_path {work}/proxy;\n'
                    '  fastcgi_temp_path {work}/fastcgi;\n'
                    '  uwsgi_temp_path {work}/uwsgi;\n'
                    '  scgi_temp_path {work}/scgi;\n'
                    '  server {{\n'
                    '    listen 127.0.0.1:{port};\n'
                    '    server_name _;\n'
                    '    location / {{\n'
                    '      proxy_pass http://unix:{sock}:;\n'
                    '      proxy_set_header Host $host;\n'
                    '      proxy_set_header X-Real-IP $remote_addr;\n'
                    '      proxy_set_header X-Forwarded-For $remote_addr;\n'
                    '      proxy_set_header X-Forwarded-Proto $scheme;\n'
                    '    }}\n'
                    '  }}\n'
                    '}}\n'
                ).format(work=work, port=frontend_port, sock=socket_path)
                # Save the disposable Nginx configuration.
                write_file(config, nginx_config)
                # Validate Nginx syntax before starting any proxy.
                syntax = subprocess.run([nginx, '-t', '-e', str(work / 'nginx-bootstrap.log'),
                                         '-c', str(config), '-p', str(work) + '/'],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        universal_newlines=True, timeout=8)
                # Stop immediately if Nginx rejects the configuration.
                if syntax.returncode != 0:
                    # Preserve a bounded piece of the diagnostic.
                    raise RuntimeError('Nginx config failed: {}'.format(syntax.stdout[-800:]))
                # Report syntax validation.
                print('[PASS] Disposable Nginx syntax validated')
                # Build an environment for Anubis without changing systemd units.
                env = os.environ.copy()
                # Bind Anubis only to this private Unix socket.
                env['BIND_NETWORK'] = 'unix'
                env['BIND'] = str(socket_path)
                # Restrict the socket to its owner for the same-UID test.
                env['SOCKET_MODE'] = '0600'
                # Direct Anubis to the temporary HTTP backend.
                env['TARGET'] = 'http://127.0.0.1:{}'.format(backend_port)
                # Configure a disposable ALLOW-only policy.
                env['POLICY_FNAME'] = str(policy)
                # Avoid collisions with existing Anubis metrics listeners.
                env['METRICS_BIND'] = '127.0.0.1:0'
                # Launch a real Anubis process owned by this user.
                anubis_process = subprocess.Popen([anubis], env=env, stdout=alog,
                                                  stderr=subprocess.STDOUT, cwd=str(work))
                # Track Anubis for reliable cleanup.
                processes.append(('Anubis', anubis_process))
                # Wait for the actual Unix listener.
                wait_for_socket(socket_path, processes, 12)
                # Verify the Unix socket is owner-only.
                if stat.S_IMODE(socket_path.stat().st_mode) != 0o600:
                    # Reject unexpected socket permissions.
                    raise RuntimeError('Anubis Unix socket is not mode 0600')
                # Report the actual transport behavior.
                print('[PASS] Real Anubis created a mode 0600 Unix socket')
                # Launch the real Nginx process without service changes.
                nginx_process = subprocess.Popen([nginx, '-e', str(work / 'nginx-bootstrap.log'),
                                                  '-c', str(config), '-p', str(work) + '/',
                                                  '-g', 'daemon off;'], stdout=nlog,
                                                 stderr=subprocess.STDOUT, cwd=str(work))
                # Track Nginx for cleanup.
                processes.append(('Nginx', nginx_process))
                # Exercise all 15 virtual hostnames through Nginx.
                for index, host in enumerate(HOSTS):
                    # Retry while the Nginx frontend starts.
                    last_error = None
                    # Bound startup retries.
                    for attempt in range(15):
                        # Detect early exit of either proxy.
                        if any(process.poll() is not None for label, process in processes):
                            # Report service failure precisely.
                            raise RuntimeError('A test proxy exited before routing completed')
                        # Try the actual HTTP request.
                        try:
                            # Send a request with a hostile forwarding header.
                            code, body = request(frontend_port, host, index, True)
                            # Stop retrying after receiving a response.
                            break
                        # Record connection failures during startup.
                        except urllib.error.URLError as error:
                            # Save the error for possible reporting.
                            last_error = error
                            # Back off before retrying.
                            time.sleep(0.2)
                    # Fail if no HTTP response was obtained.
                    else:
                        # Report the final connection error.
                        raise RuntimeError('Could not reach Nginx: {}'.format(last_error))
                    # Require the configured ALLOW policy to reach the backend.
                    if code != 200 or body != b'ISIP_WAF_UNIX_REHEARSAL_OK':
                        # Do not claim a routing pass on a challenge or error.
                        raise RuntimeError('{}: unexpected HTTP {} response'.format(host, code))
                    # Verify the backend logged exactly this request.
                    if len(REQUESTS) != index + 1:
                        # Reject missing or duplicate backend requests.
                        raise RuntimeError('{}: backend request count mismatch'.format(host))
                    # Read the actual header values that reached the backend.
                    path, actual_host, forwarded, real_ip = REQUESTS[index]
                    # Check that the hostname and test marker survived the proxies.
                    if actual_host != host or 'waf_unix_test={}'.format(index) not in path:
                        # Report a virtual-host routing mismatch.
                        raise RuntimeError('{}: backend hostname/path mismatch'.format(host))
                    # Verify the forged client address did not pass through.
                    if FORGED_IP in forwarded or FORGED_IP in real_ip:
                        # Reject a verified spoofed-header leak.
                        raise RuntimeError('{}: forged header reached backend'.format(host))
                    # Report this individual hostname's success.
                    print('[PASS] Unix proxy and header sanitization {:02d}: {}'.format(index + 1, host))
                # Report the precise scope of the passing integration.
                print('[PASS] All 15 hostnames crossed real Nginx -> Anubis Unix socket -> test backend')
                # Make the remaining untested boundaries explicit.
                print('[EXPOSURE] The socket owner can still connect directly to Anubis')
                print('[BLOCKED] Cross-UID access denial not tested')
                print('[BLOCKED] Apache TCP access isolation not tested')
                print('[BLOCKED] Actual application TLS, challenge, Fail2Ban and rollback not tested')
                # Report successful completion of the limited rehearsal.
                return 0
            # Shut down only the processes and server started above.
            finally:
                # Stop proxy processes in reverse startup order.
                for label, process in reversed(processes):
                    # Request termination and reap each process.
                    stop_process(process)
                # Stop the synthetic backend HTTP server.
                backend.shutdown()
                # Release its listening socket.
                backend.server_close()
                # Wait briefly for the serving thread to finish.
                thread.join(timeout=5)
                # Report cleanup completion.
                print('[PASS] Test-owned processes stopped; temporary files scheduled for removal')

# Start the rehearsal only when executed as the main program.
if __name__ == '__main__':
    # Convert expected failures into a nonzero process exit status.
    try:
        # Execute the isolated test.
        sys.exit(main())
    # Report ordinary runtime and configuration errors.
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        # Explain failure without claiming isolation succeeded.
        print('[FAIL] {}'.format(error))
        # Return an error status.
        sys.exit(1)

# end of file
