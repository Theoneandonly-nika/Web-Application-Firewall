#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/tests/isip_waf_production_baseline_test.py
#
# revision history:
# 20261110 (NE): initial production HTTPS acceptance baseline.
#
# purpose:
# Discover active Apache HTTPS virtual hosts and record their
# existing TLS and HTTP behavior before production WAF cutover.
#
# The test performs GET requests against "/" only.
# No redirects are followed, and no credentials are supplied.
# No configuration, service, or firewall state is modified.
#
#------------------------------------------------------------------------------

# Import standard libraries.
import argparse
import datetime
import http.client
import json
import pathlib
import re
import socket
import ssl
import subprocess
import sys

# Identify the test project.
ROOT = pathlib.Path(__file__).resolve().parent.parent

# Use the Apache executable installed on this host.
HTTPD = '/usr/sbin/httpd'

# Define the expected public address and port.
DEFAULT_ADDRESS = '198.51.100.11'
HTTPS_PORT = 443

# Bound connection and response time.
TIMEOUT = 6

# Limit response headers and avoid reading response bodies.
MAX_HEADER = 1024

# Define the expected minimum HTTPS virtual-host count.
EXPECTED_HOSTS = 15


# Report a structured result.
def report(kind, message):
    print('[{}] {}'.format(kind, message), flush=True)


# Discover actual Apache HTTPS names.
def discover_hosts():
    result = subprocess.run(
        ['sudo', '-n', HTTPD, '-S'],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        timeout=20,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            'Apache virtual-host inspection failed: ' +
            result.stdout[-1500:]
        )

    names = []
    seen = set()

    # Match the active HTTPS name-based virtual hosts.
    pattern = re.compile(
        r'port\s+443\s+namevhost\s+(\S+)'
    )

    for line in result.stdout.splitlines():
        match = pattern.search(line)

        if match is None:
            continue

        hostname = match.group(1).lower()

        if hostname in seen:
            continue

        seen.add(hostname)
        names.append(hostname)

    return names


# Send one hostname-preserving HTTPS request.
def request(address, hostname, validate_certificate):
    # Select certificate validation behavior.
    if validate_certificate:
        context = ssl.create_default_context()
    else:
        context = ssl._create_unverified_context()

    # Connect directly to the intended server address.
    connection = socket.create_connection(
        (address, HTTPS_PORT),
        timeout=TIMEOUT,
    )

    try:
        # Preserve the original hostname for TLS SNI.
        tls = context.wrap_socket(
            connection,
            server_hostname=hostname,
        )

        try:
            # Bound all subsequent socket operations.
            tls.settimeout(TIMEOUT)

            # Send a simple HTTP/1.1 GET request.
            payload = (
                'GET / HTTP/1.1\r\n'
                'Host: {}\r\n'
                'User-Agent: ISIP-WAF-Baseline/1.0\r\n'
                'Accept: */*\r\n'
                'Connection: close\r\n'
                '\r\n'
            ).format(hostname)

            tls.sendall(payload.encode('ascii'))

            # Parse the HTTP response without reading its body.
            response = http.client.HTTPResponse(tls)
            response.begin()

            # Capture the status and redirect location.
            status = response.status
            location = response.getheader('Location', '')

            # Bound the diagnostic string length.
            location = location[:MAX_HEADER]

            return status, location

        finally:
            tls.close()

    finally:
        connection.close()


# Test one virtual host.
def inspect_host(address, hostname):
    entry = {
        'hostname': hostname,
        'tls_validated': False,
        'http_status': None,
        'location': '',
        'tls_error': '',
        'request_error': '',
    }

    try:
        # Prefer a verified TLS connection.
        status, location = request(
            address,
            hostname,
            True,
        )

        entry['tls_validated'] = True
        entry['http_status'] = status
        entry['location'] = location

    except ssl.SSLError as exc:
        # Record certificate problems without hiding HTTP behavior.
        entry['tls_error'] = str(exc)

        try:
            # Retry only to discover the HTTP response.
            status, location = request(
                address,
                hostname,
                False,
            )

            entry['http_status'] = status
            entry['location'] = location

        except (OSError, ssl.SSLError, http.client.HTTPException) as retry:
            entry['request_error'] = str(retry)

    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        entry['request_error'] = str(exc)

    return entry


# Execute the complete read-only acceptance baseline.
def main():
    parser = argparse.ArgumentParser(
        description='Read-only production Apache HTTPS baseline'
    )

    # Permit an explicitly selected server address.
    parser.add_argument(
        '--address',
        default=DEFAULT_ADDRESS,
    )

    # Parse command-line arguments.
    arguments = parser.parse_args()

    # Refuse invalid address syntax.
    try:
        socket.inet_aton(arguments.address)
    except OSError:
        raise RuntimeError('Invalid IPv4 address')

    # Discover actual hostnames from Apache.
    hosts = discover_hosts()

    report('INFO', 'Production address: ' + arguments.address)
    report('INFO', 'Discovered HTTPS hosts: ' + str(len(hosts)))

    # Refuse an unexpectedly incomplete inventory.
    if len(hosts) < EXPECTED_HOSTS:
        raise RuntimeError(
            'Expected at least {} HTTPS hosts, found {}'.format(
                EXPECTED_HOSTS,
                len(hosts),
            )
        )

    # Initialize the baseline evidence.
    results = []

    # Probe each hostname independently.
    for hostname in hosts:
        entry = inspect_host(
            arguments.address,
            hostname,
        )

        results.append(entry)

        # Report the observed response without interpreting policy.
        if entry['http_status'] is not None:
            report(
                'OBSERVED',
                '{} HTTP {} TLS={}'.format(
                    hostname,
                    entry['http_status'],
                    'verified' if entry['tls_validated'] else 'unverified',
                )
            )
        else:
            report(
                'FAIL',
                '{}: {}'.format(
                    hostname,
                    entry['request_error'],
                )
            )

        # Report certificate errors separately.
        if entry['tls_error']:
            report(
                'WARN',
                '{} TLS: {}'.format(
                    hostname,
                    entry['tls_error'],
                )
            )

    # Create a timestamped evidence directory.
    evidence_root = ROOT / 'staging' / 'baseline-evidence'
    evidence_root.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    # Keep local evidence private.
    evidence_root.chmod(0o700)

    # Generate a unique run label.
    stamp = datetime.datetime.now(
        datetime.timezone.utc
    ).strftime('%Y%m%dT%H%M%S%fZ')

    # Write only response metadata, not bodies or credentials.
    destination = evidence_root / (
        'apache-https-baseline-{}.json'.format(stamp)
    )

    payload = {
        'schema': 'isip-waf-apache-https-baseline-v1',
        'created_utc': stamp,
        'address': arguments.address,
        'port': HTTPS_PORT,
        'results': results,
    }

    # Refuse to overwrite existing evidence.
    with destination.open('x') as stream:
        json.dump(payload, stream, indent=2)
        stream.write('\n')

    # Restrict evidence permissions.
    destination.chmod(0o600)

    # Report the baseline summary.
    responsive = sum(
        item['http_status'] is not None
        for item in results
    )

    verified = sum(
        item['tls_validated']
        for item in results
    )

    report(
        'INFO',
        'HTTPS responses: {}/{}'.format(
            responsive,
            len(results),
        )
    )

    report(
        'INFO',
        'Verified TLS: {}/{}'.format(
            verified,
            len(results),
        )
    )

    report('INFO', 'Evidence: ' + str(destination))

    # Refuse to call this a full application acceptance test.
    report(
        'BLOCKED',
        'Root-page checks do not certify applications or rollback'
    )

    # Identify incomplete baseline connectivity.
    if responsive != len(results):
        raise RuntimeError(
            'One or more production HTTPS hosts did not respond'
        )

    # Preserve successful observation status.
    report(
        'PASS',
        'All discovered HTTPS hosts returned a response'
    )


# Execute the test with clear error handling.
if __name__ == '__main__':
    try:
        main()
    except (
        RuntimeError,
        OSError,
        ValueError,
        subprocess.TimeoutExpired,
    ) as exc:
        report('FAIL', str(exc))
        sys.exit(1)

# end of file
