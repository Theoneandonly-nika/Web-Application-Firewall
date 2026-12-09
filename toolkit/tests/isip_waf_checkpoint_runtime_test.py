#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_checkpoint_runtime_test.py
#
# revision history:
# 20261111 (NE): test a running Apache reconstructed from the checkpoint.
#
# purpose:
# Reconstruct Apache from the protected original checkpoint and start
# it on disposable private listeners. Verify actual HTTP responses and
# authenticated TLS without modifying the production configuration.
#
#------------------------------------------------------------------------------

# Import standard libraries.
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Reuse the authenticated checkpoint reconstruction helpers.
import isip_waf_checkpoint_boot_test as recovery

# Reuse the already validated live Apache helpers.
import isip_waf_apache_backend_live_test as apache

# Reuse direct HTTPS request testing.
import isip_waf_anubis_apache_tls_test as integration

# Record the baseline HTTP statuses observed in our earlier tests.
EXPECTED = {
    'publisher.example.test': 301,
    'www.research.example.test': 301,
    'research.example.test': 200,
    'www.publisher.example.test': 200,
    'conference.example.test': 301,
    'images.example.test': 301,
    'www.conference.example.test': 200,
    'www.images.example.test': 301,
    'www.git.example.test': 301,
    'git.example.test': 503,
    'data.example.test': 301,
    'www.data.example.test': 200,
    'admin.example.test': 401,
}


# Report a failure without silently marking a partial pass.
def require(condition, message):
    if not condition:
        raise RuntimeError(message)


# Reconstruct and start the checkpoint in disposable storage.
def main():
    # Require root for checkpoint access and temporary Apache startup.
    require(os.geteuid() == 0, 'Run with sudo')

    # Refuse to attach to an existing private service.
    for port in (apache.HTTP_PORT, apache.HTTPS_PORT):
        require(
            not apache.port_in_use(port),
            'Test port {} is occupied'.format(port)
        )

    # Load and authenticate the protected checkpoint.
    checkpoint = recovery.load_checkpoint()

    metadata = checkpoint.verify_checkpoint(
        checkpoint.CHECKPOINT_ROOT,
        recovery.CHECKPOINT_ID
    )

    require(
        metadata.get('source') == '/etc/httpd',
        'Unexpected checkpoint source'
    )

    require(
        metadata.get('restorable') is False,
        'Unexpected checkpoint safety classification'
    )

    print('[PASS] Protected Apache checkpoint verified', flush=True)

    # Prepare a private working directory.
    with tempfile.TemporaryDirectory(
        prefix='isip-waf-recovery-runtime-'
    ) as directory:
        workspace = Path(directory)

        # Permit Apache workers to traverse the disposable path.
        workspace.chmod(0o755)

        root = workspace / 'httpd'
        root.mkdir(mode=0o755)

        # Reconstruct real checkpoint content.
        recovery.reconstruct(
            checkpoint,
            root,
            metadata
        )

        # Substitute only the disposable listener addresses.
        recovery.prepare_private_configuration(root)

        # Permit temporary Apache runtime directories to be traversed.
        for name in ('logs', 'run', 'state'):
            (root / name).chmod(0o755)

        # Validate that no public listener is defined.
        import isip_waf_apache_backend_config_test as base

        base.validate_listeners(root)

        # Validate the reconstructed Apache configuration.
        recovery.validate(root)

        # Identify the disposable startup log.
        log_path = workspace / 'apache-startup.log'

        process = None

        try:
            # Launch the installed Apache binary against the recovered tree.
            with log_path.open('wb') as log:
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

            # Require both private listeners to become available.
            apache.wait_for_start(process)

            print('[PASS] Recovered Apache started', flush=True)
            print('[PASS] Private HTTP and HTTPS listeners active', flush=True)

            # Exercise actual application-facing HTTP responses over TLS.
            for host, expected in EXPECTED.items():
                actual = integration.direct_request(host)

                require(
                    actual == expected,
                    '{} returned HTTP {}, expected {}'.format(
                        host, actual, expected
                    )
                )

                print(
                    '[PASS] {} | HTTP {}'.format(host, actual),
                    flush=True
                )

            print(
                '[PASS] All {} checkpoint runtime checks passed'.format(
                    len(EXPECTED)
                ),
                flush=True
            )

        except Exception:
            # Preserve diagnostics in the terminal before cleanup.
            if log_path.exists():
                print('[INFO] Disposable Apache startup log:')
                print(log_path.read_text(errors='replace')[-6000:])

            raise

        finally:
            # Terminate only the disposable process group.
            apache.stop_process(process)

            print('[INFO] Disposable Apache stopped', flush=True)

    # Report the exact demonstrated recovery property.
    print('[PASS] Checkpoint runtime rehearsal completed')
    print('[BLOCKED] Live production rollback is not yet implemented')
    print('[INFO] Production configuration and services not modified')

    return 0


# Execute the test with explicit failure reporting.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
