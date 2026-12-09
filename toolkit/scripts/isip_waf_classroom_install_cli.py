#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
# file: scripts/isip_waf_classroom_install_cli.py
# revision history:
# 20261125 (NE): Wire classroom overlay operations into the existing dispatcher.
# purpose: Edit project CLI only; never change system configuration or services.

import datetime
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def patch(source):
    marker = '# BEGIN ISIP CLASSROOM DISPATCH'
    if marker in source:
        raise ValueError('Classroom dispatch already installed; no changes made')
    anchor = 'SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"'
    if source.count(anchor) != 1:
        raise ValueError('Unexpected SCRIPT_DIR layout')
    block = '''

# BEGIN ISIP CLASSROOM DISPATCH
# Apply, inspect or restore a separate classroom configuration transaction.
#
if [[ "$COMMAND" == "classroom" ]]; then
    exec python3 "$SCRIPT_DIR/isip_waf_classroom_live.py" "${@:2}"
fi
# END ISIP CLASSROOM DISPATCH
'''
    source = source.replace(anchor, anchor + block, 1)
    anchor = "        'policy-show' 'Display installed Anubis policy and fingerprint' \\\n"
    if source.count(anchor) != 1:
        raise ValueError('Unexpected help layout')
    source = source.replace(anchor,
        "        'classroom <op> [candidate]' 'Apply, status or rollback classroom limits' \\\n" + anchor, 1)
    return source


def main():
    path = Path(__file__).resolve().parent / 'isip_wafctl.sh'
    for name in ('isip_waf_classroom.py', 'isip_waf_classroom_live.py'):
        helper = path.parent / name
        compile(helper.read_text(), str(helper), 'exec')
    source = path.read_text()
    updated = patch(source)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    backup = Path(str(path) + '.before-classroom-' + stamp)
    shutil.copy2(str(path), str(backup))
    fd, name = tempfile.mkstemp(prefix='.wafctl-classroom-', dir=str(path.parent))
    os.close(fd)
    try:
        shutil.copy2(str(path), name)
        Path(name).write_text(updated)
        subprocess.run(['/bin/bash', '-n', name], check=True)
        if path.read_text() != source:
            raise ValueError('Dispatcher changed while preparing patch')
        os.replace(name, str(path))
    finally:
        if os.path.exists(name):
            os.unlink(name)
    print('[PASS] Classroom apply/status/rollback added to wafctl; no live services changed')
    print('[BACKUP] ' + str(backup))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit('[FAIL] ' + str(error))
# end of file
