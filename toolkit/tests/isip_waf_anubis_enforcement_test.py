#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_anubis_enforcement_test.py
#
# purpose: Verify real Anubis ALLOW, DENY, and CHALLENGE via disposable Nginx.
#
# safety: No sudo, systemd, production ports, firewall, or persistent changes.
#
# revision history:
# 20261107 (NE): Initial real Anubis policy-enforcement regression test.
#
# Import the standard libraries used by this test.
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

# Define the response from the disposable backend.
BACKEND_MARKER = b'ISIP_WAF_POLICY_BACKEND_OK'
# Define the HTTP codes in this test-only policy.
DENY_CODE = 403
CHALLENGE_CODE = 429
# Record which requests reach the disposable backend.
BACKEND_REQUESTS = []
# Define a harmless local-only hostname.
HOST = 'policy-test.invalid'

# Define the backend that reports actual proxy forwarding.
class BackendHandler(http.server.BaseHTTPRequestHandler):
    # Respond to a request and record its path.
    def do_GET(self):
        # Record only the requested path.
        BACKEND_REQUESTS.append(self.path)
        # Return a fixed marker.
        self.send_response(200)
        # Specify the response content length.
        self.send_header('Content-Length', str(len(BACKEND_MARKER)))
        # Finish the headers.
        self.end_headers()
        # Send the marker to the caller.
        self.wfile.write(BACKEND_MARKER)

    # Suppress noisy synthetic backend logs.
    def log_message(self, message, *args):
        # Do not write individual requests.
        return

# Write an isolated configuration file.
def write_file(path, content):
    # Write a complete UTF-8 file.
    with open(str(path), 'w', encoding='utf-8') as stream:
        # Write its content.
        stream.write(content)

# Allocate an unused loopback listener for Nginx.
def free_port():
    # Let the kernel choose a temporary port.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        # Bind only to IPv4 loopback.
        listener.bind(('127.0.0.1', 0))
        # Return the selected port.
        return listener.getsockname()[1]

# Stop a process started by the test.
def stop_process(process):
    # Avoid interfering with processes that have already exited.
    if process.poll() is not None:
        # Reap an already exited child.
        process.wait()
        # Return after reaping.
        return
    # Ask the owned child to terminate.
    process.terminate()
    # Wait for a graceful shutdown.
    try:
        # Bound shutdown duration.
        process.wait(timeout=5)
    # Forcefully clean up an unresponsive owned child.
    except subprocess.TimeoutExpired:
        # Kill only this test-owned process.
        process.kill()
        # Reap it.
        process.wait(timeout=5)

# Read a bounded tail of a disposable service log.
def log_tail(path):
    # Return a clear message if the file is absent.
    if not path.exists():
        # Explain the missing diagnostic.
        return '(log not created)'
    # Open the file for diagnostics.
    with open(str(path), 'r', errors='replace') as stream:
        # Preserve recent startup and request errors.
        return stream.read()[-3500:]

# Send a request through the local Nginx proxy.
def request(port, path):
    # Create the local request URL.
    url = 'http://127.0.0.1:{}{}'.format(port, path)
    # Set headers normally provided by a browser.
    headers = {'Host': HOST, 'User-Agent': 'ISIP-WAF-Policy-Test/1.0'}
    # Build the HTTP request.
    req = urllib.request.Request(url, headers=headers)
    # Disable the host's environment-driven HTTP proxy for localhost.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    # Try the request without automatically visiting error pages.
    try:
        # Open with a bounded timeout.
        with opener.open(req, timeout=5) as response:
            # Preserve its status and body.
            return response.getcode(), response.read(262144)
    # Preserve intentional denial/challenge HTTP statuses.
    except urllib.error.HTTPError as error:
        # Return the response rather than treating it as transport failure.
        return error.code, error.read(262144)

# Wait until a real Unix socket has been created.
def wait_for_socket(path, process):
    # Set a deadline for service startup.
    deadline = time.monotonic() + 12
    # Retry while startup remains possible.
    while time.monotonic() < deadline:
        # Reject an Anubis crash immediately.
        if process.poll() is not None:
            # Report the actual process exit status.
            raise RuntimeError('Anubis exited with status {}'.format(process.returncode))
        # Accept only an actual Unix-domain socket.
        if path.exists() and stat.S_ISSOCK(path.stat().st_mode):
            # The socket is ready for local clients.
            return
        # Avoid continuous polling.
        time.sleep(0.1)
    # Report a startup timeout accurately.
    raise RuntimeError('Anubis socket startup timed out')

# Run the policy regression in a private temporary workspace.
def main():
    # Do not run a non-root rehearsal with unnecessary privileges.
    if os.geteuid() == 0:
        # Refuse root execution.
        raise RuntimeError('Run as your normal user, without sudo')
    # Locate installed server binaries.
    nginx = shutil.which('nginx')
    # Locate the Anubis executable.
    anubis = shutil.which('anubis')
    # Reject missing prerequisites.
    if not nginx or not anubis:
        # Provide an actionable message.
        raise RuntimeError('nginx and anubis must both be in PATH')
    # Create disposable files under the operating system temporary directory.
    with tempfile.TemporaryDirectory(prefix='isip_waf_policy_') as directory:
        # Use path objects for all generated resources.
        work = Path(directory)
        # Prevent other accounts from entering the test workspace.
        os.chmod(str(work), 0o700)
        # Define the policy path.
        policy = work / 'policy.yaml'
        # Define the Anubis Unix socket.
        sock = work / 'anubis.sock'
        # Define the Nginx configuration.
        nginx_conf = work / 'nginx.conf'
        # Define log locations.
        anubis_log = work / 'anubis.log'
        # Define the Nginx log location.
        nginx_log = work / 'nginx.log'
        # Allocate an unused loopback port for Nginx.
        nginx_port = free_port()
        # Create disposable Nginx temporary directories.
        for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
            # Create an owner-only temporary directory.
            (work / name).mkdir(mode=0o700)
        # Construct an explicit three-action test policy.
        policy_text = (
            'bots:\n'
            '  - name: rehearsal-allow\n'
            '    path_regex: "^/allow$"\n'
            '    action: ALLOW\n'
            '  - name: rehearsal-deny\n'
            '    path_regex: "^/deny$"\n'
            '    action: DENY\n'
            '  - name: rehearsal-challenge\n'
            '    path_regex: "^/challenge$"\n'
            '    action: CHALLENGE\n'
            '    challenge:\n'
            '      algorithm: fast\n'
            '      difficulty: 2\n'
            'status_codes:\n'
            '  DENY: 403\n'
            '  CHALLENGE: 429\n'
        )
        # Write the test policy without modifying installed policies.
        write_file(policy, policy_text)
        # Start a synthetic HTTP backend bound only to loopback.
        backend = http.server.HTTPServer(('127.0.0.1', 0), BackendHandler)
        # Record its actual kernel-assigned port.
        backend_port = backend.server_address[1]
        # Start the backend on a daemon thread.
        backend_thread = threading.Thread(target=backend.serve_forever)
        # Ensure abnormal parent exit does not keep Python alive.
        backend_thread.daemon = True
        # Begin serving the test marker.
        backend_thread.start()
        # Keep track of the subprocesses this test owns.
        processes = []
        # Always clean up even when a security assertion fails.
        try:
            # Create a single-host disposable Nginx proxy.
            nginx_text = (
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
            ).format(work=work, sock=sock, port=nginx_port)
            # Save the Nginx configuration.
            write_file(nginx_conf, nginx_text)
            # Verify the actual installed Nginx accepts the configuration.
            syntax = subprocess.run(
                [nginx, '-t', '-e', str(work / 'nginx-bootstrap.log'),
                 '-c', str(nginx_conf), '-p', str(work) + '/'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                universal_newlines=True, timeout=8
            )
            # Stop if Nginx rejects the configuration.
            if syntax.returncode != 0:
                # Report a bounded diagnostic.
                raise RuntimeError('Nginx syntax failed: {}'.format(syntax.stdout[-800:]))
            # Report successful syntax validation.
            print('[PASS] Disposable Nginx syntax validated', flush=True)
            # Copy the process environment for the test only.
            env = os.environ.copy()
            # Select a private Unix socket.
            env['BIND_NETWORK'] = 'unix'
            # Set the private socket path.
            env['BIND'] = str(sock)
            # Restrict socket ownership to this one account.
            env['SOCKET_MODE'] = '0600'
            # Select the disposable backend.
            env['TARGET'] = 'http://127.0.0.1:{}'.format(backend_port)
            # Select the test-specific policy file.
            env['POLICY_FNAME'] = str(policy)
            # Avoid existing metrics listeners.
            env['METRICS_BIND'] = '127.0.0.1:0'
            # Start logging output inside the disposable workspace.
            with open(str(anubis_log), 'wb') as alog, open(str(nginx_log), 'wb') as nlog:
                # Start real Anubis without a systemd change.
                anubis_proc = subprocess.Popen(
                    [anubis], env=env, cwd=str(work),
                    stdout=alog, stderr=subprocess.STDOUT
                )
                # Track only the process just created.
                processes.append(anubis_proc)
                # Wait for the actual socket.
                wait_for_socket(sock, anubis_proc)
                # Require its restricted mode.
                if stat.S_IMODE(sock.stat().st_mode) != 0o600:
                    # Fail on unintended socket access.
                    raise RuntimeError('Anubis socket is not mode 0600')
                # Confirm that real Anubis launched successfully.
                print('[PASS] Real Anubis policy server created restricted socket', flush=True)
                # Start disposable real Nginx in foreground mode.
                nginx_proc = subprocess.Popen(
                    [nginx, '-e', str(work / 'nginx-bootstrap.log'),
                     '-c', str(nginx_conf), '-p', str(work) + '/',
                     '-g', 'daemon off;'],
                    cwd=str(work), stdout=nlog, stderr=subprocess.STDOUT
                )
                # Track the Nginx supervisor.
                processes.append(nginx_proc)
                # Define three policy cases and expected status codes.
                cases = (('/allow', 200), ('/deny', DENY_CODE),
                         ('/challenge', CHALLENGE_CODE))
                # Exercise each policy once with a clean HTTP client.
                for path, expected_status in cases:
                    # Retry only while the frontend becomes ready.
                    for attempt in range(15):
                        # Fail if either server has exited.
                        if any(proc.poll() is not None for proc in processes):
                            # Preserve the identity of the failed operation.
                            raise RuntimeError('A disposable server exited unexpectedly')
                        # Send a real request through Nginx.
                        try:
                            # Capture status and body without following redirects.
                            status, body = request(nginx_port, path)
                            # The frontend accepted a request.
                            break
                        # Handle a connection before Nginx has started listening.
                        except urllib.error.URLError:
                            # Try again briefly.
                            time.sleep(0.2)
                    # Fail if Nginx never became reachable.
                    else:
                        # Report the exact failed path.
                        raise RuntimeError('Nginx unavailable for {}'.format(path))
                    # Require the configured action status.
                    if status != expected_status:
                        # Reject unexpected allow/deny/challenge behavior.
                        raise RuntimeError('{} returned HTTP {}, expected {}; Anubis log: {}'.format(
                            path, status, expected_status, log_tail(anubis_log)))
                    # Check that only ALLOW reaches the backend.
                    if path == '/allow':
                        # Require an exact backend response and one backend hit.
                        if body != BACKEND_MARKER or BACKEND_REQUESTS != ['/allow']:
                            # Prevent false ALLOW positives from error pages.
                            raise RuntimeError('ALLOW did not reach expected backend exactly once')
                        # Report allow forwarding.
                        print('[PASS] ALLOW reached disposable backend with HTTP 200', flush=True)
                    # Verify Anubis handled the denied/challenged request itself.
                    else:
                        # Require that neither protected path reached the backend.
                        if BACKEND_REQUESTS != ['/allow']:
                            # Reject a request forwarded despite its protection policy.
                            raise RuntimeError('{} unexpectedly reached backend'.format(path))
                        # Reject a backend marker disguised by an unexpected proxy error.
                        if BACKEND_MARKER in body or b'anubis' not in body.lower():
                            # Require recognizable Anubis-generated response material.
                            raise RuntimeError('{} did not return recognizable Anubis response'.format(path))
                        # Report the tested enforcement outcome.
                        print('[PASS] {} handled by Anubis with HTTP {}; backend not reached'.format(
                            path.upper().strip('/'), status), flush=True)
                # Confirm all three cases completed as intended.
                print('[PASS] Real Anubis ALLOW / DENY / CHALLENGE policy rehearsal completed', flush=True)
                # Record the remaining validation requirements.
                print('[BLOCKED] Browser challenge completion and real application compatibility untested')
                # Record the network isolation limitation.
                print('[BLOCKED] Production identity, TLS, Fail2Ban and 15-domain routing not tested here')
                # Return a successful execution status.
                return 0
        # Stop every disposable resource regardless of the result.
        finally:
            # Stop owned proxies in reverse startup order.
            for proc in reversed(processes):
                # Reap the exact subprocess created here.
                stop_process(proc)
            # Stop the disposable backend.
            backend.shutdown()
            # Close its TCP listener.
            backend.server_close()
            # Join its handler thread.
            backend_thread.join(timeout=5)
            # Report completed process cleanup.
            print('[PASS] Test-owned processes stopped; temporary workspace cleanup follows', flush=True)

# Execute only when invoked as a program.
if __name__ == '__main__':
    # Convert ordinary test failures to a nonzero exit status.
    try:
        # Run the complete isolated policy test.
        sys.exit(main())
    # Report failures without claiming that policies passed.
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        # Show an actionable failure report.
        print('[FAIL] {}'.format(error), flush=True)
        # Return a nonzero result.
        sys.exit(1)

# end of file
