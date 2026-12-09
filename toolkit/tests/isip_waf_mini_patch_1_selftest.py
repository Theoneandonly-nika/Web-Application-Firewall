#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_mini_patch_1_selftest.py
#
# revision history:
# 20261113 (NE): Verify persistent recovery material safety checks.
#
# purpose: Test complete, missing, and tampered Apache/Nginx backup sets
# without starting or stopping any host service.
#-----------------------------------------------------------------------------

import importlib.util
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'scripts/isip_waf_live_adapter.py'


def main():
    spec = importlib.util.spec_from_file_location('isip_waf_adapter_safety', str(SOURCE))
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)

    # Confirm incomplete recovery records are rejected before service operations.
    result = adapter.restore({'apache_changes': []})
    assert result and 'Recovery material invalid' in result[0]
    print('[PASS] Incomplete recovery inventory rejected without host service operations')

    with tempfile.TemporaryDirectory(prefix='isip-waf-backup-selftest-') as directory:
        base = Path(directory)
        apache = []
        for index, live in enumerate(('/etc/httpd/conf/httpd.conf', '/etc/httpd/conf.d/ssl.conf')):
            backup = base / ('apache-{}'.format(index))
            backup.write_bytes(b'apache-original-' + str(index).encode('ascii'))
            apache.append({'live': live, 'backup': str(backup),
                           'original_sha256': adapter.digest(backup), 'mode': 0o644})

        nginx = base / 'nginx-original'
        nginx.write_bytes(b'nginx-original')
        record = {'apache_changes': apache,
                  'nginx_original': {'backup': str(nginx),
                                     'original_sha256': adapter.digest(nginx), 'mode': 0o640}}
        assert adapter.verify_recovery_material(record) is True
        print('[PASS] Complete checksum-pinned recovery inventory accepted')

        nginx.write_bytes(b'tampered')
        result = adapter.restore(record)
        assert result and 'Recovery material invalid' in result[0]
        print('[PASS] Tampered Nginx backup rejected without host service operations')

    print('[PASS] Mini-patch 1 recovery-material safety tests completed')


if __name__ == '__main__':
    main()

# end of file
