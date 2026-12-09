#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_live_stage_test.py
#
# revision history:
# 20261107 (NE): add live-Apache, candidate-derived three-service staging test
#
# Start disposable Nginx and Anubis using a verified route-staging candidate.
# Compare their HTTP responses with read-only requests to the existing Apache.
# Never modify Apache, systemd, firewall, public listeners, or candidate files.
# Production HTTPS behavior, certificates, and browser challenges are excluded.
#
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

# Define the already established staging inventory schema.
#
SCHEMA = 'isip-waf-route-staging-v1'

# Limit which inventory hostnames may become HTTP Host headers.
#
HOST_RE = re.compile(r'(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')

# Limit the integrity inventory to the exact generator output.
#
EXPECTED_FILES = ('anubis.env.example', 'nginx.conf', 'review.json')

# Limit the body read and startup wait to bounded values.
#
MAX_BODY = 65536
#
STARTUP_WAIT = 12.0


def require(condition, message):
    # Reject unexpected configuration and runtime results.
    #
    if not condition:
        raise RuntimeError(message)


def sha256(data):
    # Calculate a digest without executing candidate data.
    #
    return hashlib.sha256(data).hexdigest()


def read_candidate(base):
    # Reject directory links before touching any candidate files.
    #
    require(base.is_dir() and not base.is_symlink(), 'Candidate directory missing or linked')
    # Reject unexpected files and links in the copied candidate.
    #
    expected = set(EXPECTED_FILES + ('SHA256SUMS',))
    # Examine the directory contents exactly.
    #
    require(set(p.name for p in base.iterdir()) == expected, 'Unexpected candidate directory inventory')
    # Read each input only if it is a regular, unlinked file.
    #
    content = {}
    # Iterate over all expected artifacts.
    #
    for name in sorted(expected):
        # Locate the candidate file.
        #
        path = base / name
        # Reject symbolic links and oversized files.
        #
        require(path.is_file() and not path.is_symlink(), 'Unexpected input file: ' + name)
        # Reject nonstandard hard links and large inputs.
        #
        require(path.stat().st_nlink == 1 and path.stat().st_size <= 1024 * 1024,
                'Unsafe input file: ' + name)
        # Preserve the exact bytes for checksum validation.
        #
        content[name] = path.read_bytes()
    # Parse the generator's strict hash list.
    #
    lines = content['SHA256SUMS'].decode('ascii').splitlines()
    # Enforce exactly the three generated artifacts.
    #
    require(len(lines) == len(EXPECTED_FILES), 'Invalid checksum inventory length')
    # Record seen entries to reject duplicates.
    #
    observed = {}
    # Validate every checksum line.
    #
    for line in lines:
        # Require exact SHA256SUMS formatting and a plain file name.
        #
        match = re.fullmatch(r'([0-9a-f]{64})  ([A-Za-z0-9_.-]+)', line)
        # Reject malformed entries.
        #
        require(match is not None, 'Malformed checksum line')
        # Extract the digest and file name.
        #
        digest, name = match.groups()
        # Reject duplicate entries.
        #
        require(name not in observed, 'Duplicate checksum entry')
        # Store the expected hash.
        #
        observed[name] = digest
    # Verify exact inventory membership.
    #
    require(set(observed) == set(EXPECTED_FILES), 'Unexpected checksum entries')
    # Verify content hashes.
    #
    for name in EXPECTED_FILES:
        # Fail if any generator artifact differs from its hash.
        #
        require(sha256(content[name]) == observed[name], 'Candidate file changed: ' + name)
    # Parse the candidate's structured review report.
    #
    review = json.loads(content['review.json'].decode('utf-8'))
    # Require generator version and explicit non-deployable state.
    #
    require(review.get('schema') == SCHEMA and
            review.get('status') == 'REVIEW_ONLY_NOT_DEPLOYABLE', 'Unexpected staging review schema')
    # Verify two selected hostnames are present and unique.
    #
    entries = review.get('hosts')
    # Accept only a controlled small set of selected hosts.
    #
    require(isinstance(entries, list) and 1 <= len(entries) <= 15, 'Invalid staged hostname list')
    # Extract the selected hostname values.
    #
    hosts = [entry.get('hostname') for entry in entries]
    # Validate all explicit hostname strings.
    #
    require(all(isinstance(h, str) and HOST_RE.fullmatch(h) for h in hosts),
            'Invalid candidate hostname')
    # Reject duplicates and forbidden test names.
    #
    require(len(hosts) == len(set(hosts)) and all(not h.endswith('.invalid') for h in hosts),
            'Duplicate or placeholder hostname')
    # Require the generated Nginx file to name exactly the expected hosts.
    #
    nginx_text = content['nginx.conf'].decode('utf-8')
    # Validate that the server_name line matches the generator output.
    #
    require('server_name {};'.format(' '.join(hosts)) in nginx_text,
            'Candidate Nginx hostnames do not agree with review')
    # Validate the original staging listener address.
    #
    listener = review.get('loopback_listener', '')
    # Accept only the generator's expected loopback port format.
    #
    match = re.fullmatch(r'127\.0\.0\.1:([0-9]{4,5})', listener)
    # Refuse other listener forms.
    #
    require(match is not None and 1024 <= int(match.group(1)) <= 65535,
            'Staging listener is invalid')
    # Refuse the public ports in the candidate.
    #
    require(int(match.group(1)) not in (80, 443), 'Production listener not allowed')
    # Verify both candidate Nginx listeners use that same loopback address.
    #
    require(nginx_text.count('listen {};'.format(listener)) == 2,
            'Nginx listener mismatch')
    # Verify the full contents came from the known route-generator format.
    #
    require(nginx_text.count('proxy_pass http://unix:') == 1 and
            'proxy_set_header X-Forwarded-For $remote_addr;' in nginx_text and
            'proxy_set_header X-Real-IP $remote_addr;' in nginx_text,
            'Nginx forwarding boundary not present')
    # Confirm the candidate explicitly contains unresolved review blockers.
    #
    require(isinstance(review.get('blockers'), list) and review['blockers'],
            'Candidate has no recorded production blockers')
    # Return validated data and the original candidate port.
    #
    return nginx_text, review, hosts, int(match.group(1))


def prepare_nginx(config, review, work):
    # Take the generated file, not a separately invented Nginx config.
    #
    socket_original = review.get('anubis_socket', '')
    # Require an exact expected socket proxy reference.
    #
    old = 'proxy_pass http://unix:{}:;'.format(socket_original)
    # Ensure the reference is unique.
    #
    require(config.count(old) == 1, 'Candidate Anubis socket reference mismatch')
    # Use a private disposable Unix socket under the test-owned workspace.
    #
    socket_path = work / 'anubis.sock'
    # Replace only the socket target in the generator's configuration.
    #
    config = config.replace(old, 'proxy_pass http://unix:{}:;'.format(socket_path), 1)
    # Replace the generator's shared PID path with a test-owned PID path.
    #
    old_pid = 'pid /tmp/isip-waf-stage-nginx.pid;'
    # Require the known generator header.
    #
    require(config.count(old_pid) == 1, 'Unexpected candidate PID configuration')
    # Use the test-owned PID path.
    #
    config = config.replace(old_pid, 'pid {}/nginx.pid;'.format(work), 1)
    # Keep all Nginx temporary outputs inside the private test workspace.
    #
    temp_directives = '\n'.join('  {}_temp_path {}/{};'.format(name, work, name)
                                for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
    # Verify the one expected HTTP block exists.
    #
    require(config.count('http {') == 1, 'Unexpected Nginx HTTP layout')
    # Insert disposable temporary paths without changing virtual hosts.
    #
    config = config.replace('http {', 'http {\n' + temp_directives, 1)
    # Set an isolated error log and preserve all configured server names.
    #
    require(config.count('error_log stderr notice;') == 1,
            'Unexpected candidate error log format')
    # Replace the log stream with a private diagnostic file.
    #
    config = config.replace('error_log stderr notice;',
                            'error_log {}/nginx-error.log notice;'.format(work), 1)
    # Write the runtime-only file to the disposable workspace.
    #
    path = work / 'nginx.conf'
    # Write UTF-8 without modifying the staged candidate.
    #
    path.write_text(config)
    # Return the disposable config and socket paths.
    #
    return path, socket_path


def read_http(address, port, host, path):
    # Send a real HTTP request without following redirects.
    #
    conn = http.client.HTTPConnection(address, port, timeout=7)
    # Always close the client's connection after the request.
    #
    try:
        # Avoid trusting global HTTP proxy environment settings.
        #
        conn.request('GET', path, headers={'Host': host, 'User-Agent': 'ISIP-WAF-LiveStage/1.0',
                                          'Connection': 'close'})
        # Inspect the response status, headers, and bounded body.
        #
        response = conn.getresponse()
        # Capture the exact HTTP status.
        #
        status = response.status
        # Preserve redirect destinations for parity checks.
        #
        location = response.getheader('Location')
        # Capture a small body sample for diagnostics.
        #
        body = response.read(MAX_BODY)
        # Return stable response properties.
        #
        return status, location, body
    finally:
        # Close the owned test connection.
        #
        conn.close()


def stop_owned(process):
    # Skip children already stopped.
    #
    if process.poll() is not None:
        # Reap an already-stopped child.
        #
        process.wait()
        # Return after cleanup.
        #
        return
    # Request a graceful exit from the owned child.
    #
    process.terminate()
    # Wait for normal shutdown with a short deadline.
    #
    try:
        # Wait for graceful process exit.
        #
        process.wait(timeout=6)
    except subprocess.TimeoutExpired:
        # Kill only the test-owned child.
        #
        process.kill()
        # Reap the process.
        #
        process.wait(timeout=6)


def log_tail(path):
    # Read a bounded portion of an owned diagnostic log.
    #
    if not path.exists():
        # Provide a meaningful diagnostic when no log exists.
        #
        return '(missing log)'
    # Return the last error lines without overwhelming the terminal.
    #
    return path.read_text(errors='replace')[-2500:]


def wait_socket(path, child):
    # Check readiness without relying only on a fixed sleep.
    #
    deadline = time.monotonic() + STARTUP_WAIT
    # Wait until the real Anubis Unix socket exists.
    #
    while time.monotonic() < deadline:
        # Fail immediately if the process crashes.
        #
        require(child.poll() is None, 'Anubis exited before socket readiness')
        # Require a real socket, not a substituted regular file.
        #
        if path.exists() and stat.S_ISSOCK(path.stat().st_mode):
            # Report successful socket setup.
            #
            return
        # Avoid burning CPU while waiting.
        #
        time.sleep(0.1)
    # Report startup failure.
    #
    raise RuntimeError('Anubis socket did not become ready')


def ensure_listener_free(port):
    # Reject a staging candidate if its port is already in use.
    #
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        # Permit rebinding after recently closed staging TCP connections.
        #
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Attempt a non-invasive loopback bind, closed immediately.
        #
        sock.bind(('127.0.0.1', port))


def validate_backend_url(url):
    # Require an explicit HTTP backend URL with IPv4 address and port.
    #
    parsed = urllib.parse.urlsplit(url)
    # Deny credentials, parameters, query strings, and fragments.
    #
    require(parsed.scheme == 'http' and parsed.username is None and parsed.password is None and
            parsed.path in ('', '/') and not parsed.query and not parsed.fragment,
            'Backend must be an explicit HTTP address with no extra URL components')
    # Require a literal IPv4 address, never a DNS hostname.
    #
    require(parsed.hostname is not None and re.fullmatch(r'[0-9.]+', parsed.hostname),
            'Backend must be a literal IPv4 address')
    # Reject unsupported network destinations.
    #
    require(parsed.hostname in ('127.0.0.1', '198.51.100.11'),
            'Backend must be loopback or the previously identified Apache IP')
    # Require a positive TCP port.
    #
    require(parsed.port is not None and 1 <= parsed.port <= 65535,
            'Backend TCP port is invalid')
    # Do not accept direct staging port reuse.
    #
    return parsed.hostname, parsed.port


def main():
    # Interpret only the selected staging candidate and Apache HTTP endpoint.
    #
    parser = argparse.ArgumentParser(description='Run real Nginx-Anubis against read-only Apache HTTP')
    # Locate a locally readable copy of the approved staging candidate.
    #
    parser.add_argument('--candidate', required=True, help='Local copy of root-private route staging candidate')
    # Require explicit confirmation of the production Apache HTTP target.
    #
    parser.add_argument('--apache-url', required=True, help='Current Apache HTTP endpoint, e.g. http://198.51.100.11:80')
    # Optionally leave the verified staging services up for manual browser tests.
    #
    parser.add_argument('--hold-seconds', type=int, default=0,
                        help='Keep staging alive for manual testing (0-600 seconds)')
    # Parse configuration and reject extra positional inputs.
    #
    args = parser.parse_args()
    # Refuse unbounded service lifetimes.
    #
    require(0 <= args.hold_seconds <= 600, 'Hold duration must be 0-600 seconds')
    # Refuse privilege where it is not required.
    #
    require(os.geteuid() != 0, 'Run as a normal user, without sudo')
    # Resolve installed servers.
    #
    nginx = shutil.which('nginx')
    # Locate real Anubis.
    #
    anubis = shutil.which('anubis')
    # Require both deployed binaries.
    #
    require(nginx is not None and anubis is not None, 'nginx and anubis executables required')
    # Validate all staged files before starting any service.
    #
    config, review, hosts, frontend_port = read_candidate(Path(args.candidate))
    # Validate the explicitly chosen backend.
    #
    backend_ip, backend_port = validate_backend_url(args.apache_url)
    # Prevent accidental proxy loops.
    #
    require(not (backend_ip == '127.0.0.1' and backend_port == frontend_port),
            'Backend and frontend cannot use the same address')
    # Confirm the test frontend is not already bound.
    #
    ensure_listener_free(frontend_port)
    # Establish a baseline response from real Apache before launching proxies.
    #
    baselines = {}
    # Query every selected hostname on a safe GET request.
    #
    for host in hosts:
        # Read production Apache's current HTTP behavior.
        #
        result = read_http(backend_ip, backend_port, host, '/')
        # Do not accept a transient Apache/transport failure as healthy.
        #
        require(result[0] < 500, 'Apache returned a server error for ' + host)
        # Preserve the baseline HTTP status and redirect target.
        #
        baselines[host] = result
        # Report the current real-Apache behavior.
        #
        print('[PASS] Existing Apache HTTP baseline: {} status {}'.format(host, result[0]), flush=True)
    # Build disposable process state without modifying the reviewed candidate.
    #
    with tempfile.TemporaryDirectory(prefix='isip_waf_live_stage_') as temporary:
        # Restrict all test files to the current user.
        #
        work = Path(temporary)
        # Select the runtime Anubis socket and rewritten Nginx config.
        #
        nginx_conf, anubis_sock = prepare_nginx(config, review, work)
        # Create private Nginx request and proxy temporary directories.
        #
        for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
            # Create directory inside the owned temporary workspace.
            #
            (work / name).mkdir(mode=0o700)
        # Write test-only ALLOW policy to observe real Apache response parity.
        #
        policy = work / 'allow.yaml'
        # Deliberately require all responses through Anubis while allowing data through.
        #
        policy.write_text('bots:\n  - name: stage-allow\n    action: ALLOW\n    expression: "true"\n')
        # Preflight Nginx configuration independently.
        #
        syntax = subprocess.run([nginx, '-t', '-c', str(nginx_conf), '-p', str(work) + '/'],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                universal_newlines=True, timeout=10)
        # Reject invalid Nginx runtime configurations.
        #
        require(syntax.returncode == 0, 'Nginx configuration rejected: ' + syntax.stdout[-900:])
        # Report configuration compatibility.
        #
        print('[PASS] Actual generated Nginx candidate passed syntax', flush=True)
        # Prepare the disposable Anubis environment.
        #
        env = os.environ.copy()
        # Set a private, test-owned Unix socket.
        #
        env['BIND_NETWORK'] = 'unix'
        # Specify socket location.
        #
        env['BIND'] = str(anubis_sock)
        # Require owner-only socket access.
        #
        env['SOCKET_MODE'] = '0600'
        # Target the existing Apache HTTP server only for GET requests.
        #
        env['TARGET'] = 'http://{}:{}'.format(backend_ip, backend_port)
        # Set the explicit test-only allow policy.
        #
        env['POLICY_FNAME'] = str(policy)
        # Avoid collisions with existing Anubis metrics listeners.
        #
        env['METRICS_BIND'] = '127.0.0.1:0'
        # Avoid preexisting signing keys and state in the environment.
        #
        env.pop('ED25519_PRIVATE_KEY_HEX', None)
        # Track subprocesses for unconditional cleanup.
        #
        children = []
        # Select the owned diagnostic logs.
        #
        anubis_log = work / 'anubis.log'
        # Select the Nginx log.
        #
        nginx_log = work / 'nginx.log'
        # Always stop only subprocesses created by this script.
        #
        try:
            # Open the owned process logs for the duration of the run.
            #
            with anubis_log.open('wb') as alog, nginx_log.open('wb') as nlog:
                # Start Anubis using its real installed executable.
                #
                child = subprocess.Popen([anubis], cwd=str(work), env=env,
                                         stdout=alog, stderr=subprocess.STDOUT)
                # Record the Anubis process identity.
                #
                children.append(child)
                # Wait for Anubis to create its restricted Unix socket.
                #
                wait_socket(anubis_sock, child)
                # Refuse unintended socket permissions.
                #
                require(stat.S_IMODE(anubis_sock.stat().st_mode) == 0o600,
                        'Anubis socket is not owner-only')
                # Start the Nginx configuration exported from the route candidate.
                #
                frontend = subprocess.Popen([nginx, '-c', str(nginx_conf), '-p', str(work) + '/',
                                             '-g', 'daemon off;'], cwd=str(work),
                                            stdout=nlog, stderr=subprocess.STDOUT)
                # Track the exact Nginx process for cleanup.
                #
                children.append(frontend)
                # Verify each hostname independently through the complete chain.
                #
                for host in hosts:
                    # Allow Nginx a short bounded startup interval.
                    #
                    deadline = time.monotonic() + STARTUP_WAIT
                    # Collect the first valid frontend response.
                    #
                    while True:
                        # Ensure neither service silently exited.
                        #
                        require(all(p.poll() is None for p in children),
                                'Staging service exited: ' + log_tail(anubis_log) + '\n' + log_tail(nginx_log))
                        # Attempt a real staged request with the configured Host.
                        #
                        try:
                            # Preserve HTTP status, redirect Location, and response body.
                            #
                            result = read_http('127.0.0.1', frontend_port, host, '/')
                            # Accept the connection and continue with assertions.
                            #
                            break
                        except (OSError, http.client.HTTPException):
                            # Fail on startup timeout rather than looping forever.
                            #
                            require(time.monotonic() < deadline,
                                    'Staging Nginx not ready: ' + log_tail(nginx_log))
                            # Wait briefly while Nginx becomes ready.
                            #
                            time.sleep(0.15)
                    # Retrieve the existing Apache baseline response.
                    #
                    baseline = baselines[host]
                    # Reject Anubis/Nginx error pages in lieu of real backend content.
                    #
                    require(result[0] == baseline[0] and result[0] < 500,
                            'HTTP status parity failed for {} ({} vs {}): {}'.format(
                                host, result[0], baseline[0], log_tail(anubis_log)))
                    # Compare absolute redirect destinations where provided.
                    #
                    require(result[1] == baseline[1],
                            'Redirect parity failed for {} ({} vs {})'.format(host, result[1], baseline[1]))
                    # For ordinary non-redirect responses, compare the full bounded sample.
                    #
                    if result[1] is None:
                        # Require the same body sample from both paths.
                        #
                        require(result[2] == baseline[2], 'Backend body parity failed for ' + host)
                    # Report the verified hostname.
                    #
                    print('[PASS] Real Apache HTTP parity through Nginx -> Anubis: {} status {}'.format(
                        host, result[0]), flush=True)
                # Mark the rehearsal complete, not production acceptance.
                #
                print('[PASS] Real production-derived three-service HTTP staging rehearsal complete', flush=True)
                # Report the temporary local listener for manual verification.
                #
                print('[INFO] Temporary staging URL: http://127.0.0.1:{}/'.format(frontend_port), flush=True)
                # Keep test-owned services alive only when explicitly requested.
                #
                if args.hold_seconds:
                    # Provide a copyable HTTP request for another terminal.
                    #
                    print('[INFO] Test with: curl -i -H \'Host: {}\' http://127.0.0.1:{}/'.format(
                        hosts[0], frontend_port), flush=True)
                    # Keep the session alive while both services are healthy.
                    #
                    until = time.monotonic() + args.hold_seconds
                    # Maintain the bounded manual-testing window.
                    #
                    while time.monotonic() < until:
                        # Reject any unexpected proxy exit.
                        #
                        require(all(p.poll() is None for p in children),
                                'A staging service exited during manual-testing window')
                        # Pause briefly to avoid busy waiting.
                        #
                        time.sleep(min(0.5, until - time.monotonic()))
                # Preserve unresolved acceptance requirements honestly.
                #
                print('[BLOCKED] HTTPS, app sessions, browser challenges, client-IP parity, and cutover untested', flush=True)
                # Return a success code when all assertions passed.
                #
                return 0
        finally:
            # Shutdown in reverse startup order.
            #
            for child in reversed(children):
                # Stop only explicitly owned child processes.
                #
                stop_owned(child)
            # Report successful cleanup.
            #
            print('[PASS] Test-owned Nginx and Anubis stopped; temporary files removed', flush=True)


# Execute a standalone rehearsal with clear failures.
#
if __name__ == '__main__':
    # Fail closed for invalid input, unavailable services, and parity differences.
    #
    try:
        # Execute one bounded staging session.
        #
        sys.exit(main())
    except (RuntimeError, ValueError, OSError, json.JSONDecodeError,
            subprocess.TimeoutExpired, http.client.HTTPException) as error:
        # Print one actionable error without exposing production files.
        #
        print('[FAIL] {}'.format(error), flush=True)
        # Return a nonzero exit status.
        #
        sys.exit(1)

# end of file
