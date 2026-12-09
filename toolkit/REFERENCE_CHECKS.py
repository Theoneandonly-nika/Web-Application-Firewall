#!/usr/bin/env python3
"""Validate the sanitized reference and selected disposable original tests.

The remaining runtime/integration tests are source references, not automatically
executed by this program. Run without sudo on Linux with Python 3 and Bash.
"""
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
FIXTURES = (
    'tests/isip_waf_classroom_transaction_test.py',
    'tests/isip_waf_policy_update_selftest.py',
    'tests/isip_waf_policy_frontend_selftest.py',
    'tests/isip_waf_cutover_adapter_selftest.py',
    'research/tests/test_inventory.py',
)


def main():
    manifest = json.loads((ROOT/'PUBLIC_MANIFEST.json').read_text())
    for entry in manifest['files']:
        relative = Path(entry['path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('unsafe export inventory path')
        target = ROOT/relative
        if target.is_symlink() or not target.is_file():
            raise ValueError('missing or linked reference file: '+entry['path'])
        if hashlib.sha256(target.read_bytes()).hexdigest()!=entry['sha256']:
            raise ValueError('reference checksum mismatch: '+entry['path'])
    print('[PASS] Public reference inventory',flush=True)
    python_count, shell_count = 0, 0
    for path in ROOT.rglob('*.py'):
        ast.parse(path.read_text(),filename=str(path))
        python_count+=1
    for path in ROOT.rglob('*.sh'):
        subprocess.run(['bash','-n',str(path)],check=True,timeout=20)
        shell_count+=1
    print('[PASS] Python syntax: {}; Bash syntax: {}'.format(python_count,shell_count),flush=True)
    result=subprocess.run(['bash',str(ROOT/'scripts/isip_wafctl.sh'),'help'],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    if result.returncode or b'AVAILABLE COMMANDS' not in result.stdout:
        raise ValueError('reference CLI help failed')
    print('[PASS] Original CLI help without live operations',flush=True)
    for relative in FIXTURES:
        print('[FIXTURE] '+relative,flush=True)
        subprocess.run([sys.executable,str(ROOT/relative)],check=True,timeout=90)
    print('[PASS] Five selected disposable fixture programs; other rehearsals not run',flush=True)


if __name__=='__main__':
    main()
# end of file
