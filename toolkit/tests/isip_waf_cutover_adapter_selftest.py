#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_cutover_adapter_selftest.py
#
# revision history:
# 20261113 (NE): Cover interrupted preparation and Nginx swap recovery.
# 20261113 (NE): Update scratch recovery fixture for complete three-file backups.
# 20261113 (NE): Verify reversible Nginx and Apache restoration in scratch files.
#
# purpose: Exercise complete Apache and Nginx recovery with checksum-pinned
# originals, while redirecting all writes into temporary scratch files.
# No host service, firewall, listener or production configuration is touched.
#------------------------------------------------------------------------------

from pathlib import Path
import hashlib
import importlib.util
import tempfile

# Import the live adapter without invoking its command-line entrypoint.
#
ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'scripts' / 'isip_waf_live_adapter.py'
SPEC = importlib.util.spec_from_file_location('isip_waf_live_adapter_test', str(SOURCE))
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def digest(path):
    # Compute the hash of a disposable recovery backup.
    #
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    # Set up scratch-only originals, backups, and modified configurations.
    #
    with tempfile.TemporaryDirectory(prefix='isip-waf-adapter-selftest-') as temp:
        base = Path(temp)
        nginx = base / 'nginx.conf'
        nginx_backup = base / 'nginx.original'
        apache_http = base / 'httpd.conf'
        apache_ssl = base / 'ssl.conf'
        apache_http_backup = base / 'httpd.original'
        apache_ssl_backup = base / 'ssl.original'

        # Create independent originals and modified live test files.
        #
        pairs = (
            (nginx, nginx_backup, b'original nginx\n'),
            (apache_http, apache_http_backup, b'original httpd\n'),
            (apache_ssl, apache_ssl_backup, b'original ssl\n'),
        )
        for live, backup, original in pairs:
            backup.write_bytes(original)
            live.write_bytes(b'changed ' + original)

        # The recovery contract requires exact canonical Apache paths.
        # Map these paths to scratch destinations for the mock writer.
        #
        canonical_http = '/etc/httpd/conf/httpd.conf'
        canonical_ssl = '/etc/httpd/conf.d/ssl.conf'
        scratch_destinations = {
            canonical_http: apache_http,
            canonical_ssl: apache_ssl,
            str(nginx): nginx,
        }

        # Replace every possible host-touching dependency with test mocks.
        #
        MODULE.ACTIVE_NGINX = nginx
        operations = []
        real_atomic_write = MODULE.atomic_write

        class Result:
            returncode = 0
            stdout = ''

        def mock_call(*args):
            operations.append(('call', args))
            return Result()

        def mock_checked(*args):
            operations.append(('checked', args))
            return ''

        def mock_probe(*args):
            operations.append(('probe', args))

        def mock_atomic_write(path, content, mode):
            # Refuse any write outside the three explicit scratch mappings.
            #
            destination = scratch_destinations.get(str(path))
            if destination is None:
                raise AssertionError('Unexpected recovery write: {}'.format(path))
            operations.append(('write', str(path)))
            real_atomic_write(destination, content, mode)

        MODULE.call = mock_call
        MODULE.checked = mock_checked
        MODULE.probe_all = mock_probe
        MODULE.atomic_write = mock_atomic_write

        # Record two complete Apache backups and one Nginx original.
        #
        record = {
            'nginx_original': {
                'backup': str(nginx_backup),
                'original_sha256': digest(nginx_backup),
                'mode': 0o600,
            },
            'apache_changes': [
                {
                    'live': canonical_http,
                    'backup': str(apache_http_backup),
                    'original_sha256': digest(apache_http_backup),
                    'mode': 0o600,
                },
                {
                    'live': canonical_ssl,
                    'backup': str(apache_ssl_backup),
                    'original_sha256': digest(apache_ssl_backup),
                    'mode': 0o600,
                },
            ],
            'preflight_probes': [{'hostname': 'example.invalid', 'expected_status': 200}],
            'public_ip': '198.51.100.11',
        }

        # Verify all recovery material before making any mock operation.
        #
        assert MODULE.verify_recovery_material(record) is True
        assert not operations

        # Recover all three scratch configurations and request health probes.
        #
        errors = MODULE.restore(record)
        assert not errors, errors
        for live, backup, _ in pairs:
            assert live.read_bytes() == backup.read_bytes()
        assert ('probe', (record['preflight_probes'], record['public_ip'])) in operations
        print('[PASS] Both Apache configs and Nginx restored from verified scratch backups')

        # Corrupt the SSL backup; ensure no service or file operation occurs.
        #
        apache_ssl.write_bytes(b'changed ssl again\n')
        apache_ssl_backup.write_bytes(b'tampered ssl backup\n')
        operations.clear()
        errors = MODULE.restore(record)
        assert errors and 'Recovery material invalid' in errors[0], errors
        assert not operations, operations
        assert apache_ssl.read_bytes() == b'changed ssl again\n'
        print('[PASS] Tampered Apache SSL backup rejected before service operations')

        # Restore the SSL original, then omit its backup from the inventory.
        #
        apache_ssl_backup.write_bytes(b'original ssl\n')
        incomplete = dict(record)
        incomplete['apache_changes'] = record['apache_changes'][:1]
        operations.clear()
        errors = MODULE.restore(incomplete)
        assert errors and 'Recovery material invalid' in errors[0], errors
        assert not operations, operations
        print('[PASS] Incomplete Apache recovery inventory rejected before service operations')

        # Redirect the live journal and privilege check to scratch.
        MODULE.STATE = base
        MODULE.os.geteuid = lambda: 0
        journal = base / 'current.json'
        for phase in MODULE.PRE_CHANGE_PHASES:
            real_atomic_write(journal, ('{"phase": "%s"}' % phase).encode(), 0o600)
            MODULE.atomic_write = real_atomic_write
            MODULE.rollback()
            assert MODULE.journal_read(journal)['phase'] == 'recovered'
            assert not operations, operations

        # Permit journal writes while keeping every recovery write in scratch.
        scratch_destinations[str(journal)] = journal
        MODULE.atomic_write = mock_atomic_write
        real_atomic_write(nginx, b'interrupted nginx swap\n', 0o600)
        interrupted = dict(record, phase='nginx_config_change_started')
        MODULE.journal_write(journal, interrupted)
        MODULE.rollback()
        assert nginx.read_bytes() == nginx_backup.read_bytes()
        assert MODULE.journal_read(journal)['phase'] == 'rolled_back'
        print('[PASS] Rollback recovered the interrupted Nginx configuration swap')

    # All scratch files are deleted when the temporary directory exits.
    #
    print('[PASS] Adapter self-test completed without host service operations')


if __name__ == '__main__':
    main()

# end of file
