#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/isip_waf_https_stage_test.py
#
# revision history:
# 20261107 (NE): Accept an operator-reviewed staging policy file without new controllers.
# 20261107 (NE): Added opt-in Anubis challenge mode to existing HTTPS staging.
# 20261107 (NE): support Python 3.6 with ThreadingMixIn HTTP bridge
# 20261107 (NE): add production-derived TLS staging with verified HTTPS Apache upstream
#
# Launch test-owned Nginx TLS -> Anubis -> local HTTP bridge -> Apache HTTPS.
# The bridge verifies Apache's TLS identity for the requested approved hostname.
# No changes are made to Apache, systemd, firewall, production TLS files, or DNS.
# Reuse the already validated read-only route candidate and HTTP test primitives.
#
import argparse
import gzip
import http.client
import io
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

# Import the tested candidate validation and lifecycle helpers from the HTTP runner.
#
import isip_waf_live_stage_test as stage

# Choose an isolated TLS staging listener that does not overlap existing services.
#
DEFAULT_PORT = 18443

# Keep response inspection bounded and avoid copying large application responses.
#
MAX_BODY = 1024 * 1024

# Restrict the exact production HTTPS address; it is used only for GET/HEAD.
#
BACKEND_IP = '127.0.0.1'
BACKEND_PORT = 443

# Prevent accidentally proxying sensitive request headers into an authenticated site.
#
REQUEST_HEADERS = ('user-agent', 'accept', 'accept-language')

# Exclude hop-by-hop response metadata from the bridge's HTTP/1.0 output.
#
HOP_HEADERS = frozenset(('connection', 'keep-alive', 'proxy-authenticate',
                         'proxy-authorization', 'te', 'trailer', 'transfer-encoding',
                         'upgrade', 'content-length'))


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    # Implement the threaded HTTP bridge on Rocky Linux 8 Python 3.6.
    #
    daemon_threads = True
    # Allow immediate socket reuse after an interrupted staging rehearsal.
    #
    allow_reuse_address = True


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    # Connect to a fixed IPv4 address, while verifying TLS for the named site.
    #
    def __init__(self, hostname, timeout=8):
        # Require the system trust store and hostname checks for production Apache.
        #
        context = ssl.create_default_context()
        # Preserve the hostname for both certificate checks and SNI.
        #
        super().__init__(hostname, port=BACKEND_PORT, timeout=timeout, context=context)

    def connect(self):
        # Avoid DNS-based backend changes and reach the established local TLS listener.
        #
        raw = socket.create_connection((BACKEND_IP, BACKEND_PORT), self.timeout)
        # Close the raw socket if the TLS negotiation fails.
        #
        try:
            # Verify the Apache certificate against the domain, not 127.0.0.1.
            #
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            # Prevent a descriptor leak on failed certificate validation.
            #
            raw.close()
            # Propagate TLS errors to the caller.
            #
            raise


def apache_https(host, path, headers=None, method='GET'):
    # Connect to the existing Apache HTTPS service without altering its listeners.
    #
    conn = PinnedHTTPSConnection(host)
    # Ensure caller-supplied headers cannot override the destination hostname.
    #
    upstream_headers = {'Host': host, 'Connection': 'close',
                        'User-Agent': 'ISIP-WAF-HTTPS-Stage/1.0'}
    # Include only an explicitly permitted subset of ordinary browser headers.
    #
    for name, value in (headers or {}).items():
        # Ignore all untrusted forwarding, authorization, and cookie headers.
        #
        if name.lower() in REQUEST_HEADERS:
            # Preserve allowed request presentation headers only.
            #
            upstream_headers[name] = value
    # Close this connection after each read-only request.
    #
    try:
        # Forward GET/HEAD without following redirects.
        #
        conn.request(method, path, headers=upstream_headers)
        # Obtain the real Apache HTTPS response.
        #
        response = conn.getresponse()
        # Preserve status and a limited response body.
        #
        return response.status, response.getheaders(), response.read(MAX_BODY if method == 'GET' else 0)
    finally:
        # Release the owned HTTPS connection.
        #
        conn.close()


def make_handler(allowed_hosts):
    # Restrict bridge traffic to the hostnames reviewed in the staging candidate.
    #
    allowed = frozenset(allowed_hosts)

    class BridgeHandler(BaseHTTPRequestHandler):
        # Never write requests into a shared system access log.
        #
        def log_message(self, fmt, *args):
            # Keep only minimal test-local diagnostics; no request bodies or secrets.
            #
            return

        def do_GET(self):
            # Serve a read-only GET by forwarding it to the actual HTTPS vhost.
            #
            self.forward('GET')

        def do_HEAD(self):
            # Serve a read-only HEAD without forwarding request bodies.
            #
            self.forward('HEAD')

        def forward(self, method):
            # Match the reviewed hostname exactly and reject userinfo/ports.
            #
            host = self.headers.get('Host', '')
            # Deny nonapproved names before connecting to production Apache.
            #
            if host not in allowed:
                # Expose no proxy service for arbitrary destinations.
                #
                self.send_error(421, 'Unapproved staging hostname')
                # Stop handling this request.
                #
                return
            # Refuse absolute URL request targets and unsafe backslashes.
            #
            if not self.path.startswith('/') or self.path.startswith('//') or '\\' in self.path:
                # Do not provide open-proxy behavior.
                #
                self.send_error(400, 'Invalid request target')
                # Stop handling this request.
                #
                return
            # Forward only harmless browser presentation headers.
            #
            headers = {key: value for key, value in self.headers.items()}
            # Send Apache's read-only HTTPS response back to Anubis.
            #
            try:
                # Preserve path and query while verifying upstream TLS hostname.
                #
                status, response_headers, body = apache_https(host, self.path, headers, method)
            except (OSError, ssl.SSLError, http.client.HTTPException) as error:
                # Fail closed rather than silently bypassing certificate checks.
                #
                print('[FAIL] Apache HTTPS upstream: {}'.format(error), flush=True)
                # Return an ordinary gateway failure to staging.
                #
                self.send_error(502, 'Apache HTTPS upstream failed')
                # Stop handling this request.
                #
                return
            # Relay Apache's response status without rewriting redirects.
            #
            self.send_response(status)
            # Relay headers except connection-specific metadata and lengths.
            #
            for name, value in response_headers:
                # Filter hop-by-hop and length metadata we regenerate.
                #
                if name.lower() not in HOP_HEADERS:
                    # Preserve application response headers for browser inspection.
                    #
                    self.send_header(name, value)
            # Report the bounded body length sent by this disposable bridge.
            #
            self.send_header('Content-Length', str(len(body)))
            # Close the connection after the response to avoid stream ambiguity.
            #
            self.send_header('Connection', 'close')
            # Complete the response headers.
            #
            self.end_headers()
            # Do not write a response body for HEAD.
            #
            if method == 'GET':
                # Send the upstream response body unmodified.
                #
                self.wfile.write(body)

    # Return a separate handler bound to this candidate's reviewed hostname set.
    #
    return BridgeHandler


def add_tls_to_candidate(nginx_conf, hostnames, original_port, tls_port, cert, key):
    # Transform the verified candidate's two HTTP listeners into TLS listeners.
    #
    config = nginx_conf.read_text()
    # Reject accidental use of the selected frontend's existing port.
    #
    stage.require(tls_port != original_port, 'TLS port must differ from the prior HTTP staging port')
    # Require only the two expected listener lines from the validated generator.
    #
    old = 'listen 127.0.0.1:{};'.format(original_port)
    # Reject unknown Nginx structures rather than applying broad substitutions.
    #
    stage.require(config.count(old) == 2, 'Unexpected generated Nginx listeners')
    # Introduce a test-owned self-signed certificate; never use production keys.
    #
    replacement = ('listen 127.0.0.1:{} ssl;\n'.format(tls_port) +
                   '    ssl_certificate {};\n'.format(cert) +
                   '    ssl_certificate_key {};'.format(key))
    # Replace precisely the two candidate listen directives.
    #
    config = config.replace(old, replacement)
    # Require the original forwarding protocol directive exactly once.
    #
    stage.require(config.count('proxy_set_header X-Forwarded-Proto $scheme;') == 1,
                  'Candidate forwarded-protocol behavior changed')
    # Preserve the correct external HTTPS scheme (now represented by $scheme).
    #
    nginx_conf.write_text(config)


def generate_certificate(work, hosts):
    # Create temporary test-only TLS credentials locally with OpenSSL.
    #
    openssl = shutil.which('openssl')
    # Stop if the system cannot generate a disposable certificate.
    #
    stage.require(openssl is not None, 'openssl is required for temporary staging TLS')
    # Place test-only certificate and key inside the private temporary directory.
    #
    key = work / 'stage.key'
    # Select the ephemeral certificate path.
    #
    cert = work / 'stage.crt'
    # Include all approved hostnames in subject alternative names.
    #
    san = ','.join('DNS:' + name for name in hosts)
    # Generate a short-lived self-signed certificate without an interactive prompt.
    #
    cmd = [openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
           '-days', '1', '-sha256', '-keyout', str(key), '-out', str(cert),
           '-subj', '/CN=' + hosts[0], '-addext', 'subjectAltName=' + san]
    # Capture OpenSSL's output rather than spamming the user's terminal.
    #
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, timeout=15)
    # Abort if certificate creation fails.
    #
    stage.require(result.returncode == 0, 'OpenSSL certificate generation failed: ' + result.stdout[-700:])
    # Prevent users other than the owner from reading the test-only key.
    #
    key.chmod(0o600)
    # Return the two test-only credentials.
    #
    return cert, key


def read_tls_frontend(host, port, path='/'):
    # Reach staging Nginx over real TLS with a deliberately untrusted test cert.
    #
    context = ssl._create_unverified_context()
    # The unverified context applies only to our disposable frontend certificate.
    #
    conn = http.client.HTTPSConnection('127.0.0.1', port=port, context=context, timeout=7)
    # Always close the test connection.
    #
    try:
        # Ask for one actual application page without following redirects.
        #
        conn.request('GET', path, headers={'Host': host,
                                           'User-Agent': 'ISIP-WAF-HTTPS-Stage/1.0',
                                           'Accept-Encoding': 'gzip',
                                           'Connection': 'close'})
        # Obtain Nginx's and Anubis's combined response.
        #
        response = conn.getresponse()
        # Preserve status, redirect, content type and a bounded body sample.
        #
        # Read a bounded response sample.
        #
        body = response.read(MAX_BODY)

        # Decompress Anubis challenges only when gzip was negotiated.
        #
        if (response.getheader('Content-Encoding') or '').lower().strip() == 'gzip':

            # Limit decoded output to prevent excessive memory consumption.
            #
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as compressed:
                body = compressed.read(MAX_BODY + 1)

            # Reject responses larger than the test's inspection limit.
            #
            if len(body) > MAX_BODY:
                raise RuntimeError('Decompressed HTTPS response exceeds inspection limit')

        # Return the response status, headers, and decoded body.
        #
        return response.status, response.getheader('Location'), response.getheader('Content-Type'), body
    finally:
        # Ensure no connection is leaked after response evaluation.
        #
        conn.close()


def main():
    # Accept the already generated candidate and bounded staging lifecycle options.
    #
    parser = argparse.ArgumentParser(description='HTTPS Nginx -> Anubis -> real Apache HTTPS staging')
    # Read the same private candidate already used by the successful HTTP test.
    #
    parser.add_argument('--candidate', required=True)
    # Allow a nonconflicting loopback TLS listener.
    #
    parser.add_argument('--port', type=int, default=DEFAULT_PORT)
    # Permit a bounded manual browser inspection after the real-page checks pass.
    #
    parser.add_argument('--hold-seconds', type=int, default=300)
    # Enable a real Anubis proof-of-work challenge in the same staging chain.
    #
    parser.add_argument('--challenge', action='store_true',
                        help='Exercise Anubis CHALLENGE instead of HTTP content parity')
    # Load a version-controlled Anubis policy instead of generating a throwaway one.
    #
    parser.add_argument('--policy-file', default=None,
                        help='Reviewed Anubis YAML policy (requires --challenge)')
    # Parse user-provided options.
    #
    args = parser.parse_args()
    # Refuse privileged operation and public listener port numbers.
    #
    stage.require(os.geteuid() != 0, 'Run as an ordinary user; no sudo')
    # Reject unbounded service lifetime and unsafe frontend ports.
    #
    stage.require(1024 <= args.port <= 65535 and args.port not in (8443, 8444),
                  'Use a free, non-production TLS staging port')
    # Bound staging to at most 30 minutes to avoid forgotten processes.
    #
    stage.require(0 <= args.hold_seconds <= 1800, 'Hold duration must be 0-1800 seconds')
    # Custom policies are only accepted for the already tested challenge mode.
    #
    stage.require(args.policy_file is None or args.challenge,
                  '--policy-file requires --challenge')
    # Validate the input file before launching temporary services.
    #
    policy_source = None
    # Only accept an existing regular YAML file of manageable size.
    #
    if args.policy_file is not None:
        # Resolve its path before entering the private runtime directory.
        #
        policy_source = Path(args.policy_file).resolve(strict=True)
        # Avoid copying arbitrary files such as devices and large inputs.
        #
        stage.require(policy_source.is_file() and policy_source.suffix in ('.yaml', '.yml')
                      and 0 < policy_source.stat().st_size <= 1024 * 1024,
                      'Policy must be a nonempty YAML file under 1 MiB')
    # Use installed, real Nginx and Anubis binaries.
    #
    nginx = shutil.which('nginx')
    # Find the installed Anubis binary.
    #
    anubis = shutil.which('anubis')
    # Reject missing executables rather than creating a fake HTTP response.
    #
    stage.require(nginx is not None and anubis is not None, 'nginx and anubis are required')
    # Verify the entire candidate inventory and SHA256 file first.
    #
    candidate, review, hosts, old_port = stage.read_candidate(Path(args.candidate))
    # Require the new TLS frontend listener to be free.
    #
    stage.ensure_listener_free(args.port)
    # Check Apache's real HTTPS responses with verified certificate identities.
    #
    baselines = {}
    # Compare host-specific real HTTPS content before starting any proxy.
    #
    for host in hosts:
        # Read Apache over TLS with hostname verification and SNI.
        #
        status, headers, body = apache_https(host, '/')
        # Accept real application content and legitimate host-specific redirects.
        #
        stage.require(status in (200, 301, 302, 307, 308),
                      'Unexpected Apache HTTPS status {} for {}'.format(status, host))
        # Require a nonempty upstream response to exclude empty proxy stubs.
        #
        stage.require(bool(body), 'Empty Apache HTTPS response for ' + host)
        # Store status, Location, Content-Type and body-size for parity diagnostics.
        #
        meta = dict((name.lower(), value) for name, value in headers)
        # Preserve upstream response semantics for later validation.
        #
        baselines[host] = (status, meta.get('location'), meta.get('content-type'), len(body))
        # Report verified upstream HTTPS content.
        #
        print('[PASS] Apache HTTPS content: {} status {} ({} bytes sampled)'.format(
            host, status, len(body)), flush=True)
    # Require at least one real page rather than a rehearsal of redirects alone.
    #
    stage.require(any(value[0] == 200 for value in baselines.values()),
                  'All selected HTTPS virtual hosts redirect; choose a content-bearing hostname')
    # Create and own all disposable staging artifacts and processes.
    #
    with tempfile.TemporaryDirectory(prefix='isip_waf_https_stage_') as temp:
        # Restrict the staging workspace to this one user.
        #
        work = Path(temp)
        # Prepare exact candidate configuration using the existing tested helper.
        #
        nginx_conf, anubis_sock = stage.prepare_nginx(candidate, review, work)
        # Create all known Nginx temporary directories before its syntax check.
        #
        for name in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
            # Keep temporary Nginx files owned by the current operator.
            #
            (work / name).mkdir(mode=0o700)
        # Generate a disposable self-signed TLS certificate with correct SANs.
        #
        cert, key = generate_certificate(work, hosts)
        # Change only the temporary Nginx listener to HTTPS, preserving routing.
        #
        add_tls_to_candidate(nginx_conf, hosts, old_port, args.port, cert, key)
        # Keep the selected Anubis policy inside the temporary working directory.
        #
        policy = work / 'policy.yaml'
        # Use the same explicit proof-of-work policy already tested in isolation.
        #
        if policy_source is not None:
            # Copy the reviewed policy into the private runtime for this staging run.
            #
            shutil.copyfile(str(policy_source), str(policy))
            # Do not make staging policy readable by other local accounts.
            #
            policy.chmod(0o600)
            # Show which reviewed policy is being tested.
            #
            print('[INFO] Anubis policy: {}'.format(policy_source), flush=True)
        elif args.challenge:
            # Challenge every ordinary request in this disposable staging environment.
            #
            policy.write_text(
                'bots:\n'
                '  - name: stage-browser-challenge\n'
                '    expression: "true"\n'
                '    action: CHALLENGE\n'
                '    challenge:\n'
                '      algorithm: fast\n'
                '      difficulty: 2\n'
                'status_codes:\n'
                '  CHALLENGE: 429\n'
            )
        else:
            # Preserve the existing known-good application parity behavior.
            #
            policy.write_text('bots:\n  - name: stage-allow\n    action: ALLOW\n    expression: "true"\n')
        # Validate the real TLS Nginx configuration before starting any process.
        #
        syntax = subprocess.run([nginx, '-t', '-c', str(nginx_conf), '-p', str(work) + '/'],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                universal_newlines=True, timeout=10)
        # Abort on any TLS certificate or Nginx configuration error.
        #
        stage.require(syntax.returncode == 0, 'TLS Nginx configuration failed: ' + syntax.stdout[-1200:])
        # Report successful syntax validation.
        #
        print('[PASS] Generated candidate Nginx TLS configuration validated', flush=True)
        # Start the fixed-target local bridge on a random available loopback port.
        #
        bridge = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(hosts))
        # Restrict the bridge to short-lived daemon request handlers.
        #
        bridge.daemon_threads = True
        # Run the Python bridge on its own test-owned thread.
        #
        bridge_thread = threading.Thread(target=bridge.serve_forever, daemon=True)
        # Track subprocesses for unconditional reverse-order shutdown.
        #
        children = []
        # Always stop the test-owned bridge after child cleanup.
        #
        try:
            # Begin serving only approved hostnames on a loopback-only port.
            #
            bridge_thread.start()
            # Build the disposable Anubis runtime environment.
            #
            env = os.environ.copy()
            # Bind Anubis to its private Unix socket instead of a public listener.
            #
            env['BIND_NETWORK'] = 'unix'
            # Select the private socket generated for this test only.
            #
            env['BIND'] = str(anubis_sock)
            # Restrict Unix socket permissions to this operator.
            #
            env['SOCKET_MODE'] = '0600'
            # Route Anubis through the read-only HTTPS bridge.
            #
            env['TARGET'] = 'http://127.0.0.1:{}'.format(bridge.server_port)
            # Use an explicit test-only permissive policy to prove content parity.
            #
            env['POLICY_FNAME'] = str(policy)
            # Prevent interference with existing metrics services.
            #
            env['METRICS_BIND'] = '127.0.0.1:0'
            # Avoid inheriting previously configured Anubis signing credentials.
            #
            env.pop('ED25519_PRIVATE_KEY_HEX', None)
            # Keep diagnostic logs entirely within the temporary directory.
            #
            alog = work / 'anubis.log'
            # Keep Nginx logs separate from Anubis logs.
            #
            nlog = work / 'nginx.log'
            # Open test-private diagnostics for both real server processes.
            #
            with alog.open('wb') as aout, nlog.open('wb') as nout:
                # Start the actual Anubis executable with the exact selected policy.
                #
                ap = subprocess.Popen([anubis], cwd=str(work), env=env,
                                      stdout=aout, stderr=subprocess.STDOUT)
                # Track Anubis ownership for final cleanup.
                #
                children.append(ap)
                # Ensure its restricted Unix socket exists before starting Nginx.
                #
                stage.wait_socket(anubis_sock, ap)
                # Reject incorrect socket permissions.
                #
                stage.require(stat.S_IMODE(anubis_sock.stat().st_mode) == 0o600,
                              'Test-only Anubis socket permissions are too broad')
                # Start the real Nginx server with HTTPS enabled on loopback only.
                #
                np = subprocess.Popen([nginx, '-c', str(nginx_conf), '-p', str(work) + '/',
                                       '-g', 'daemon off;'], cwd=str(work),
                                      stdout=nout, stderr=subprocess.STDOUT)
                # Track Nginx ownership for final cleanup.
                #
                children.append(np)
                # Send one verified TLS response through all proxy layers per host.
                #
                for host in hosts:
                    # Bound the readiness polling interval.
                    #
                    deadline = time.monotonic() + stage.STARTUP_WAIT
                    # Wait for the actual HTTPS listener to become available.
                    #
                    while True:
                        # Report any crashed process immediately.
                        #
                        stage.require(all(p.poll() is None for p in children),
                                      'Staging service exited: ' + stage.log_tail(alog) + '\n' + stage.log_tail(nlog))
                        # Request real content over staging TLS and through Anubis.
                        #
                        try:
                            # Do not treat connection startup timing as a parity failure.
                            #
                            result = read_tls_frontend(host, args.port)
                            # Keep the complete received result for status checking.
                            #
                            break
                        except (OSError, ssl.SSLError, http.client.HTTPException):
                            # Fail after a bounded startup interval.
                            #
                            stage.require(time.monotonic() < deadline,
                                          'TLS staging listener not ready: ' + stage.log_tail(nlog))
                            # Retry startup only while both processes remain running.
                            #
                            time.sleep(0.15)
                    # Confirm Anubis enforces a challenge before reaching Apache.
                    #
                    if args.challenge:
                        # Expect the challenge response proven by the prior Anubis test.
                        #
                        stage.require(result[0] == 429 and b'anubis' in result[3].lower(),
                                      'Expected Anubis HTTP 429 challenge for {}: got {}; {}'.format(
                                          host, result[0], stage.log_tail(alog)))
                        # Report a real challenge served over the staging HTTPS frontend.
                        #
                        print('[PASS] Nginx TLS -> Anubis CHALLENGE: {} HTTP 429'.format(host), flush=True)
                        # Continue to verify the next selected hostname.
                        #
                        continue
                    # Read the baseline status, redirect, content type, and body size.
                    #
                    baseline = baselines[host]
                    # Match the real HTTPS status and redirect behavior for this hostname.
                    #
                    stage.require(result[0] == baseline[0] and result[1] == baseline[1] and bool(result[3]),
                                  'HTTPS application response failed for {}: status {}, redirect {}; {}'.format(
                                      host, result[0], result[1], stage.log_tail(alog)))
                    # Ensure the content type remains the same as real Apache HTTPS.
                    #
                    stage.require(result[2] == baseline[2],
                                  'Content-Type mismatch for {}: {} vs {}'.format(
                                      host, result[2], baseline[2]))
                    # Report the genuine application path through the staged chain.
                    #
                    print('[PASS] Nginx TLS -> Anubis -> Apache HTTPS: {} status {} ({} bytes sampled)'.format(
                        host, result[0], len(result[3])), flush=True)
                # Describe only the outcome actually verified in this run.
                #
                if args.challenge:
                    # The browser must still demonstrate successful challenge completion.
                    #
                    print('[PASS] Real HTTPS Anubis challenges issued for selected hosts', flush=True)
                    # A challenge response is not proof of browser completion.
                    #
                    print('[INFO] Open the URL in Edge to test challenge completion', flush=True)
                else:
                    # Preserve the existing content parity success message.
                    #
                    print('[PASS] Reviewed hostnames match Apache HTTPS; at least one returns content 200', flush=True)
                # Explain the self-signed certificate, not a production-issued credential.
                #
                print('[INFO] Temporary loopback HTTPS listener: 127.0.0.1:{}'.format(args.port), flush=True)
                # Tell the user precisely which hostname to test from the browser.
                #
                print('[INFO] Browser URL: https://{}:{}/'.format(hosts[0], args.port), flush=True)
                # Keep the listener up only for the requested finite inspection window.
                #
                until = time.monotonic() + args.hold_seconds
                # Check child health throughout the manual browsing period.
                #
                while time.monotonic() < until:
                    # Refuse silently crashed services.
                    #
                    stage.require(all(p.poll() is None for p in children),
                                  'Staging service exited during browser inspection')
                    # Avoid tight polling while preserving Ctrl+C responsiveness.
                    #
                    time.sleep(min(0.5, until - time.monotonic()))
                # State remaining validation gaps without claiming production readiness.
                #
                if args.challenge:
                    # Browser challenge completion has not been automated by this script.
                    #
                    print('[BLOCKED] Browser challenge completion and production cutover not automated', flush=True)
                else:
                    # The ALLOW mode does not exercise active challenge policy.
                    #
                    print('[BLOCKED] Browser challenges, sensitive app workflows, complete route parity and cutover untested', flush=True)
                # Return success after verifying actual content through the chain.
                #
                return 0
        finally:
            # Stop Nginx, then Anubis, without touching production services.
            #
            for child in reversed(children):
                # Use the already-tested graceful process terminator.
                #
                stage.stop_owned(child)
            # Stop only the bridge started by this test.
            #
            bridge.shutdown()
            # Close the private bridge listener and free its ephemeral port.
            #
            bridge.server_close()
            # Report unconditional cleanup in normal and Ctrl+C paths.
            #
            print('[PASS] Temporary Nginx, Anubis and HTTPS bridge stopped', flush=True)


# Handle expected errors and user-initiated cancellation without traceback noise.
#
def _stop_https_stage(_signum, _frame):
    # Gracefully unwind the existing Nginx/Anubis/bridge cleanup.
    raise KeyboardInterrupt()


if __name__ == '__main__':
    # Detached staging receives SIGTERM from WAFctl stop.
    signal.signal(signal.SIGTERM, _stop_https_stage)
    # Keep user-visible diagnostics concise and actionable.
    #
    try:
        # Execute one bounded real-HTTPS staging rehearsal.
        #
        sys.exit(main())
    except KeyboardInterrupt:
        # A manual Ctrl+C is an expected way to close the ephemeral stage.
        #
        print('[INFO] Staging interrupted by operator', flush=True)
        # Return a normal shell status for intentional cleanup.
        #
        sys.exit(130)
    except (RuntimeError, ValueError, OSError, ssl.SSLError,
            http.client.HTTPException, subprocess.TimeoutExpired) as error:
        # Report the failure without touching real services.
        #
        print('[FAIL] {}'.format(error), flush=True)
        # Return an error code for failed tests.
        #
        sys.exit(1)

# end of file
