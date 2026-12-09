#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
# file: tests/isip_waf_classroom_transaction_test.py
# revision history:
# 20261125 (NE): Scratch apply/rollback failures; no system services operated.

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
import isip_waf_classroom as policy
import isip_waf_classroom_live as live
import isip_waf_classroom_install_cli as installer


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source_config():
    text = 'http {\n'
    for host in list(policy.HOSTS) + ['fixture{}.invalid'.format(i) for i in range(11)]:
        text += '''    server {
        listen 198.51.100.11:443 ssl;
        server_name %s;
        location / {
            limit_req zone=isip_waf_requests burst=40 nodelay;
            limit_conn isip_waf_clients 16;
            limit_conn isip_waf_total 128;
            proxy_pass http://unix:/run/isip-waf-anubis/anubis.sock:;
        }
    }
''' % host
    return (text + '}\n').encode()


class Transaction(unittest.TestCase):
    def setUp(self):
        # Fixture apply/rollback messages must not look like live operations.
        self.captured = contextlib.redirect_stdout(io.StringIO())
        self.captured.__enter__()
        self.temp = tempfile.TemporaryDirectory(prefix='isip-classroom-transaction-')
        self.root = Path(self.temp.name)
        self.config = self.root / 'live.conf'
        self.before = source_config()
        self.config.write_bytes(self.before)
        self.config.chmod(0o640)
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700)
        folder = self.root / 'candidate'
        folder.mkdir()
        self.candidate = folder / 'nginx.candidate.conf'
        self.after = policy.render(self.before.decode()).encode()
        self.candidate.write_bytes(self.after)
        (folder / 'nginx.before.conf').write_bytes(self.before)
        (folder / 'plan.json').write_text(json.dumps({
            'source': str(self.config), 'hosts': policy.HOSTS,
            'policy': policy.POLICY, 'source_sha256': sha(self.before),
            'candidate_sha256': sha(self.after)}))
        # No root filesystem or real command is accessed by transaction fixtures.
        self.patches = [patch.object(live, 'LIVE', self.config),
                        patch.object(live, 'STATE', self.state),
                        patch.object(live, 'secure', lambda p: Path(p).read_bytes()),
                        patch.object(live, 'run', return_value=''),
                        patch.object(live, 'probes')]
        self.mocks = [item.start() for item in self.patches]

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()
        self.captured.__exit__(None, None, None)

    def test_commit_then_exact_rollback(self):
        live.apply(self.candidate)
        record = live.read_record()
        self.assertEqual(record['phase'], 'committed')
        self.assertEqual(self.config.read_bytes(), self.after)
        self.assertEqual(Path(record['backup']).read_bytes(), self.before)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        live.restore(record)
        self.assertEqual(self.config.read_bytes(), self.before)
        self.assertEqual(live.read_record()['phase'], 'rolled_back')

    def test_source_drift_refused(self):
        self.config.write_bytes(self.before + b'# unrelated change\n')
        with self.assertRaises(ValueError):
            live.apply(self.candidate)
        self.assertFalse((self.state / 'current.json').exists())
        self.assertTrue(self.config.read_bytes().endswith(b'# unrelated change\n'))

    def test_candidate_tamper_refused(self):
        self.candidate.write_bytes(self.after + b'# tampered\n')
        with self.assertRaises(ValueError):
            live.apply(self.candidate)
        self.assertEqual(self.config.read_bytes(), self.before)

    def test_health_failure_restores(self):
        self.mocks[-1].side_effect = [None, RuntimeError('fixture probe failure'), None]
        with self.assertRaises(RuntimeError):
            live.apply(self.candidate)
        self.assertEqual(self.config.read_bytes(), self.before)
        self.assertEqual(live.read_record()['phase'], 'rolled_back')

    def test_reload_failure_restores(self):
        calls = []
        def commands(args):
            if args[:2] == ['systemctl', 'reload']:
                calls.append(args)
                if len(calls) == 1:
                    raise RuntimeError('fixture reload failure')
            return ''
        self.mocks[-2].side_effect = commands
        with self.assertRaises(RuntimeError):
            live.apply(self.candidate)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.config.read_bytes(), self.before)
        self.assertEqual(live.read_record()['phase'], 'rolled_back')

    def test_backup_tamper_refuses_rollback(self):
        live.apply(self.candidate)
        record = live.read_record()
        Path(record['backup']).write_bytes(b'tampered')
        with self.assertRaises(ValueError):
            live.restore(record)
        self.assertEqual(self.config.read_bytes(), self.after)

    def test_drift_refuses_rollback(self):
        live.apply(self.candidate)
        record = live.read_record()
        self.config.write_bytes(self.after + b'# unrelated\n')
        with self.assertRaises(ValueError):
            live.restore(record)
        self.assertTrue(self.config.read_bytes().endswith(b'# unrelated\n'))

    def test_interrupted_record_recovers(self):
        live.apply(self.candidate)
        record = live.read_record()
        record['phase'] = 'reload_started'
        live.write_record(record)
        live.restore(live.read_record())
        self.assertEqual(self.config.read_bytes(), self.before)

    def test_failed_recovery_record_retained(self):
        self.mocks[-1].side_effect = [None, RuntimeError('new config failure'),
                                     RuntimeError('restore health failed')]
        with self.assertRaises(RuntimeError):
            live.apply(self.candidate)
        self.assertEqual(live.read_record()['phase'], 'recovery_required')
        self.assertEqual(self.config.read_bytes(), self.before)


class Dispatcher(unittest.TestCase):
    def test_patch_arity_and_duplicate_refusal(self):
        source = '''#!/bin/bash
set -u
COMMAND="$1"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
display_help() {
    printf '%s %s\\n' \\
        'policy-show' 'Display installed Anubis policy and fingerprint' \\
        help 'Help'
}
'''
        result = installer.patch(source)
        self.assertIn('"${@:2}"', result)
        self.assertEqual(result.count('# BEGIN ISIP CLASSROOM DISPATCH'), 1)
        with self.assertRaises(ValueError):
            installer.patch(result)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.sh') as stream:
            stream.write(result)
            stream.flush()
            import subprocess
            subprocess.run(['/bin/bash', '-n', stream.name], check=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
# end of file
