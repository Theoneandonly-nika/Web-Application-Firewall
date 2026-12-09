#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: research/tests/test_inventory.py
#
# revision history:
# 20261119 (NE): Test Research source inventory coverage and redaction.
#

# Import the collector from the sibling Research source directory.
#
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('research_cli', Path(__file__).resolve().parents[1] / 'cli.py')
research = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(research)


# Keep all filesystem observations in disposable directories.
#
class InventoryTests(unittest.TestCase):
    def test_readable_and_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'access.log'
            self.assertEqual(research.file_info(path)['status'], 'missing')
            path.write_text('private request payload')
            record = research.file_info(path)
            self.assertEqual(record['status'], 'readable')
            self.assertEqual(record['size_bytes'], path.stat().st_size)
            self.assertNotIn('private request payload', str(record))

    def test_rotation_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            for index in range(research.LIMIT + 1):
                (Path(directory) / ('access.log.' + str(index))).touch()
            record = research.log_inventory('fixture', directory + '/access.log*')
            self.assertEqual(len(record['files']), research.LIMIT)
            self.assertTrue(record['truncated'])

    def test_permission_failure(self):
        with mock.patch.object(research.os, 'scandir', side_effect=PermissionError()):
            record = research.log_inventory('fixture', '/fixture/access*')
        self.assertEqual(record['status'], 'permission_denied')

    def test_metrics_allowlist(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'anubis.env'
            path.write_text('ED25519_PRIVATE_KEY_HEX=secret-value\nMETRICS_BIND=127.0.0.1:0\n')
            record = research.metrics_inventory(path)
            self.assertEqual(record['settings'], {'METRICS_BIND': '127.0.0.1:0'})
            self.assertNotIn('secret-value', str(record))

    def test_journal_metadata_only(self):
        fixture = [(0, 'LoadState=loaded\nActiveState=active\n'),
                   (0, '{"MESSAGE":"private message", "__REALTIME_TIMESTAMP":"123"}\n')]
        with mock.patch.object(research, 'command_output', side_effect=fixture):
            record = research.unit_inventory('fixture.service')
        self.assertEqual(record['journal'], 'visible_records')
        self.assertEqual(record['latest_visible_realtime_us'], '123')
        self.assertNotIn('private message', str(record))

    def test_unavailable_service(self):
        with mock.patch.object(research, 'command_output', return_value=(None, '')):
            record = research.unit_inventory('fixture.service')
        self.assertEqual(record['status'], 'unavailable')
        self.assertEqual(record['journal'], 'unavailable')

    def test_nginx_log_destinations(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'nginx.conf'
            path.write_text('# access_log /ignored;\nlog_format combined "$request";\n'
                            'access_log /var/log/test.log combined;\n')
            record = research.nginx_inventory(path)
            self.assertEqual(record['log_formats'], ['combined'])
            self.assertEqual(record['logs'], [{'directive': 'access_log',
                                             'arguments': '/var/log/test.log combined'}])


# Run the fixtures without root or host service access.
#
if __name__ == '__main__':
    unittest.main()

# end of file
