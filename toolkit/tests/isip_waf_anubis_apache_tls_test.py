#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_anubis_apache_tls_test.py
#
# revision history:
# 20261110 (NE): added authenticated Anubis-to-Apache TLS rehearsal.
#
# purpose:
# Test real HTTP forwarding from disposable Anubis to disposable Apache.
# Preserve backend TLS verification and per-host SNI.
# Use a temporary allow-only policy for routing tests.
# Never modify or restart production services.
#

# Import standard libraries.
import http.client
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Reuse the passing Apache runtime test helpers.
import isip_waf_apache_backend_live_test as apache

# Define the disposable Anubis listener.
ANUBIS_PORT = 18924

# Define the disposable metrics listener.
METRICS_PORT = 19090

# Define the private backend address.
BACKEND = 'https://127.0.0.1:18443'

# Define the local request path.
REQUEST_PATH = '/'

# Define request timeout.
TIMEOUT = 8


# Wait for a process to create its private TCP listener.
def wait_for_listener(process, port):
    for attempt in range(100):
        if process.poll() is not None:
            raise RuntimeError(
                'Process exited with {}'.format(process.returncode)
            )

        if apache.port_in_use(port):
            return

        time.sleep(0.1)

    raise RuntimeError(
        'Listener {} did not become available'.format(port)
    )


# Send a direct, hostname-verified HTTPS request to Apache.
def direct_request(host):
    context = ssl.create_default_context()

    with socket.create_connection(
        ('127.0.0.1', apache.HTTPS_PORT),
        TIMEOUT
    ) as connection:
        with context.wrap_socket(
            connection,
            server_hostname=host
        ) as tls:

            request = (
                'GET {} HTTP/1.1\r\n'
                'Host: {}\r\n'
                'X-Forwarded-Proto: https\r\n'
                'User-Agent: ISIP-WAF-Rehearsal\r\n'
                'Connection: close\r\n'
                '\r\n'
            ).format(REQUEST_PATH, host)

            tls.sendall(request.encode('ascii'))

            response = tls.recv(4096)

    return parse_status(response)


# Extract an HTTP status code.
def parse_status(response):
    first_line = response.split(b'\r\n', 1)[0]

    parts = first_line.split()

    if len(parts) < 2 or not parts[0].startswith(b'HTTP/'):
        raise RuntimeError(
            'Invalid HTTP response: {}'.format(
                repr(first_line[:150])
            )
        )

    return int(parts[1])


# Send the equivalent request through Anubis.
def proxied_request(host):
    connection = http.client.HTTPConnection(
        '127.0.0.1',
        ANUBIS_PORT,
        timeout=TIMEOUT
    )

    try:
        connection.putrequest(
            'GET',
            REQUEST_PATH,
            skip_host=True
        )

        connection.putheader('Host', host)
        connection.putheader('X-Forwarded-Proto', 'https')
        connection.putheader('User-Agent', 'ISIP-WAF-Rehearsal')
        connection.putheader('Connection', 'close')
        connection.endheaders()

        response = connection.getresponse()
        status = response.status

        response.read(256)

        return status

    finally:
        connection.close()


# Stop only a process group created by this rehearsal.
def stop_process(process):
    apache.stop_process(process)


# Display recent logs when a test fails.
def show_log(path):
    if path.exists():
        print('[INFO] {}:'.format(path.name))
        print(path.read_text(errors='replace')[-5000:])


# Run the integration test.
def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')

    # Refuse an occupied listener.
    for port in (
        apache.HTTP_PORT,
        apache.HTTPS_PORT,
        ANUBIS_PORT,
        METRICS_PORT
    ):
        if apache.port_in_use(port):
            raise RuntimeError(
                'Port {} already occupied; refusing test'.format(port)
            )

    # Reuse our 13 known trusted HTTPS hostnames.
    hosts = apache.get_hosts()

    # Create a root-private disposable configuration tree.
    with tempfile.TemporaryDirectory(
        prefix='isip-waf-anubis-apache-'
    ) as directory:
        root = Path(directory)

        # Stage Apache and validate its complete configuration.
        apache.prepare(root)

        # Create a temporary policy used exclusively for routing.
        policy = root / 'allow-only.yaml'

        policy.write_text(
            'bots:\n'
            '  - name: isolated-routing-test\n'
            '    path_regex: ".*"\n'
            '    action: ALLOW\n'
        )

        # Define the separate process logs.
        apache_log = root / 'apache-startup.log'
        anubis_log = root / 'anubis-startup.log'

        # Track only the processes started by this test.
        apache_process = None
        anubis_process = None

        try:
            # Start the disposable Apache backend.
            with apache_log.open('wb') as log:
                apache_process = subprocess.Popen(
                    [
                        '/usr/sbin/httpd',
                        '-d', str(root),
                        '-f', str(root / 'conf/httpd.conf'),
                        '-DFOREGROUND'
                    ],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True
                )

            # Require both Apache backend listeners.
            apache.wait_for_start(apache_process)

            print('[PASS] Disposable Apache started')

            # Start the actual installed Anubis binary.
            with anubis_log.open('wb') as log:
                anubis_process = subprocess.Popen(
                    [
                        '/usr/bin/anubis',
                        '-bind', '127.0.0.1:{}'.format(ANUBIS_PORT),
                        '-metrics-bind',
                        '127.0.0.1:{}'.format(METRICS_PORT),
                        '-target', BACKEND,
                        '-target-sni', 'auto',
                        '-target-insecure-skip-verify=false',
                        '-policy-fname', str(policy),
                        '-use-remote-address'
                    ],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True
                )

            # Require the Anubis listener to become available.
            wait_for_listener(anubis_process, ANUBIS_PORT)

            print('[PASS] Disposable Anubis started')
            print('[PASS] Backend TLS verification enabled')
            print('[INFO] Backend SNI follows Host header')

            # Compare Apache responses with Anubis responses.
            failures = []

            for host in hosts:
                try:
                    direct = direct_request(host)
                    proxied = proxied_request(host)

                    if direct != proxied:
                        raise RuntimeError(
                            'Apache HTTP {} vs Anubis HTTP {}'.format(
                                direct,
                                proxied
                            )
                        )

                    print(
                        '[PASS] {} | HTTP {}'.format(
                            host,
                            proxied
                        )
                    )

                except Exception as error:
                    failures.append(host)
                    print(
                        '[FAIL] {} | {}'.format(host, error)
                    )

            # Refuse to report partial success.
            if failures:
                raise RuntimeError(
                    '{} of {} hosts failed'.format(
                        len(failures),
                        len(hosts)
                    )
                )

            print(
                '[PASS] All {} hosts forwarded through real Anubis'.format(
                    len(hosts)
                )
            )

        except Exception:
            # Show diagnostics before destroying the test environment.
            show_log(apache_log)
            show_log(anubis_log)
            raise

        finally:
            # Stop Anubis before stopping its backend.
            stop_process(anubis_process)
            stop_process(apache_process)

            print('[INFO] Disposable processes stopped')

    print('[PASS] Anubis-to-Apache rehearsal completed')
    print('[INFO] Production Apache was not restarted')

    return 0


# Execute the test with explicit failure reporting.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
