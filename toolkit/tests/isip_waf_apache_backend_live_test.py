#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_apache_backend_live_test.py
#
# revision history:
# 20261110 (NE): added temporary Apache HTTPS runtime rehearsal.
#
# purpose:
# Start a disposable Apache backend using the proposed configuration.
# Verify HTTP listener access and authenticated HTTPS handshakes.
# Stop only the disposable Apache process group after testing.
#

# Import standard libraries.
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Reuse the previously validated configuration staging helpers.
import isip_waf_apache_backend_config_test as base

# Define known potentially retired hosts.
EXCLUDED_HOSTS = {
    'retired.example.test',
    'www.retired.example.test',
}

# Define the private backend addresses.
BACKEND_ADDRESS = '127.0.0.1'
HTTP_PORT = 18081
HTTPS_PORT = 18443


# Check whether a private listener is already occupied.
def port_in_use(port):
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        connection.settimeout(1)
        return connection.connect_ex((BACKEND_ADDRESS, port)) == 0
    finally:
        connection.close()


# Extract the expected named HTTPS hosts.
def get_hosts():
    content = (
        base.PROPOSED / 'virtualhost.conf'
    ).read_text()

    blocks = re.findall(
        r'^\s*<VirtualHost\s+\*:18443\s*>(.*?)^\s*</VirtualHost>',
        content,
        re.MULTILINE | re.DOTALL
    )

    hosts = []

    for block in blocks:
        match = re.search(
            r'^\s*ServerName\s+(\S+)',
            block,
            re.MULTILINE
        )

        if match:
            hosts.append(match.group(1))

    if len(hosts) != 15 or len(set(hosts)) != 15:
        raise RuntimeError('Expected 15 unique HTTPS hosts')

    if not EXCLUDED_HOSTS.issubset(set(hosts)):
        raise RuntimeError('Expected excluded hosts not found')

    return [host for host in hosts if host not in EXCLUDED_HOSTS]


# Build a separate Apache configuration tree.
def prepare(root):
    for folder in ('conf', 'conf.d', 'conf.modules.d'):
        base.copy_config(
            base.APACHE_ROOT / folder,
            root / folder
        )

    (root / 'modules').symlink_to(
        (base.APACHE_ROOT / 'modules').resolve()
    )

    (root / 'logs').mkdir()
    (root / 'run').mkdir()

    for filename, relative_path in base.REPLACEMENTS.items():
        destination = root / relative_path

        if destination.is_symlink():
            destination.unlink()

        shutil.copyfile(
            str(base.PROPOSED / filename),
            str(destination)
        )

    main_config = root / 'conf' / 'httpd.conf'
    content = main_config.read_text()

    updated, count = re.subn(
        r'(?m)^\s*ServerRoot\s+["\']?/etc/httpd["\']?\s*$',
        'ServerRoot "{}"'.format(root),
        content
    )

    if count != 1:
        raise RuntimeError('Unexpected ServerRoot configuration')

    main_config.write_text(updated)

    # Permit Apache workers to traverse the temporary tree.
    root.chmod(0o755)

    # Refuse unexpected active listener directives.
    base.validate_listeners(root)

    # Reuse the installed Apache syntax validator.
    base.run_apache(root, '-t')


# Wait for the disposable server to become available.
def wait_for_start(process):
    for attempt in range(100):
        if process.poll() is not None:
            raise RuntimeError(
                'Disposable Apache exited with {}'.format(
                    process.returncode
                )
            )

        if port_in_use(HTTP_PORT) and port_in_use(HTTPS_PORT):
            return

        time.sleep(0.1)

    raise RuntimeError('Disposable Apache startup timed out')


# Verify one HTTPS host with standard certificate validation.
def check_host(host, context):
    with socket.create_connection(
        (BACKEND_ADDRESS, HTTPS_PORT),
        timeout=5
    ) as connection:
        with context.wrap_socket(
            connection,
            server_hostname=host
        ) as tls:
            print(
                '[PASS] {} | {}'.format(
                    host,
                    tls.version()
                )
            )


# Stop only the process group created by this test.
def stop_process(process):
    if process is None:
        return

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return

    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

        process.wait()


# Run the runtime rehearsal.
def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')

    # Refuse to attach to preexisting listeners.
    for port in (HTTP_PORT, HTTPS_PORT):
        if port_in_use(port):
            raise RuntimeError(
                'Private port {} is already occupied'.format(port)
            )

    # Identify the 13 currently trusted hosts.
    hosts = get_hosts()

    # Use standard trusted TLS verification.
    context = ssl.create_default_context()

    # Create a disposable configuration environment.
    with tempfile.TemporaryDirectory(
        prefix='isip-waf-apache-live-'
    ) as directory:
        root = Path(directory)

        # Prepare and validate the Apache configuration.
        prepare(root)

        # Record startup diagnostics in the temporary directory.
        log_path = root / 'startup.log'

        process = None

        try:
            with log_path.open('wb') as log:
                # Start only the isolated Apache configuration.
                process = subprocess.Popen(
                    [
                        '/usr/sbin/httpd',
                        '-d', str(root),
                        '-f', str(root / 'conf/httpd.conf'),
                        '-DFOREGROUND',
                    ],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True
                )

                # Verify both private listeners become available.
                wait_for_start(process)

                print('[PASS] Private Apache HTTP listener active')
                print('[PASS] Private Apache HTTPS listener active')

                # Test all 13 trusted HTTPS hostnames.
                failures = []

                for host in hosts:
                    try:
                        check_host(host, context)
                    except Exception as error:
                        print('[FAIL] {} | {}'.format(host, error))
                        failures.append(host)

                if failures:
                    raise RuntimeError(
                        '{} of {} HTTPS checks failed'.format(
                            len(failures), len(hosts)
                        )
                    )

                print(
                    '[PASS] All {} backend TLS checks passed'.format(
                        len(hosts)
                    )
                )

        except Exception:
            # Preserve useful startup diagnostics in terminal output.
            if log_path.exists():
                print('[INFO] Apache startup log:')
                print(
                    log_path.read_text(errors='replace')[-6000:]
                )

            raise

        finally:
            # Stop only the disposable server.
            stop_process(process)

            print('[INFO] Disposable Apache stopped')

    print('[PASS] Runtime rehearsal completed')
    print('[INFO] No production service was restarted')

    return 0


# Execute the test and report failures.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
