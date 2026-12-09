#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/install_isip_waf_checkpoint.py
#
# revision history:
#
# 20261107 (NE): integrate root-controlled Apache checkpoint commands
#
# Install one vetted helper and add safe controller dispatch with a backup.
# No production services, firewall rules, or Apache files are changed.

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

# Define the fixed controller anchors.
HELP_ANCHOR = "    printf '%-29s %s\\n' 'verify-release <id>' 'Verify release integrity'"
DISPATCH_ANCHOR = '# report unsupported commands'


def require(condition, description):
    # Refuse unexpected source layouts rather than guessing.
    if not condition:
        raise RuntimeError(description)


def main():
    # Require the project root and prepared checkpoint helper source.
    require(len(sys.argv) == 3,
            'Usage: install_isip_waf_checkpoint.py <project-root> <checkpoint-source.py>')
    root = Path(sys.argv[1]).resolve()
    source = Path(sys.argv[2]).resolve()
    controller = root / 'scripts' / 'isip_wafctl.sh'
    helper = root / 'scripts' / 'isip_waf_checkpoint.py'
    backup = root / 'scripts' / 'isip_wafctl.sh.before-checkpoint'
    # Prevent silent overwrite of implementation files or backups.
    require(os.geteuid() != 0, 'Run installer as project owner, not root')
    require(controller.is_file() and not controller.is_symlink(), 'Controller missing or linked')
    require(source.is_file() and not source.is_symlink(), 'Checkpoint source missing or linked')
    require(not helper.exists() and not helper.is_symlink(), 'Checkpoint helper already installed')
    require(not backup.exists() and not backup.is_symlink(), 'Controller backup already exists')
    # Ensure the checkpoint implementation passes Python compilation.
    subprocess.run([sys.executable, '-m', 'py_compile', str(source)], check=True)
    original = controller.read_text()
    require(original.count(HELP_ANCHOR) == 1, 'Help insertion anchor unavailable')
    require(original.count(DISPATCH_ANCHOR) == 1, 'Dispatch insertion anchor unavailable')
    require('"$COMMAND" == "checkpoint"' not in original, 'Checkpoint already integrated')
    help_lines = '''

    # display Apache-only checkpoint operations
    #
    printf '%-29s %s\\n' 'checkpoint production' 'Capture protected Apache-only backup'
    printf '%-29s %s\\n' 'verify-checkpoint <id>' 'Verify Apache-only checkpoint hashes'
    printf '%-29s %s\\n' 'rehearse-checkpoint <id>' 'Verify scratch file reconstruction' '''
    dispatch = '''# process protected Apache-only checkpoint operations
#
if [[ "$COMMAND" == "checkpoint" ||
      "$COMMAND" == "verify-checkpoint" ||
      "$COMMAND" == "rehearse-checkpoint" ]]; then

    # require one argument, never infer the target environment
    #
    if [[ $# -ne 2 ]]; then
        echo 'error: checkpoint command requires one argument' >&2
        exit 1
    fi

    # require the production baseline for capture
    #
    if [[ "$COMMAND" == "checkpoint" ]]; then
        if [[ "$2" != "production" ]]; then
            echo 'error: checkpoint capture target must be production' >&2
            exit 1
        fi
        python3 "${SCRIPT_DIR}/isip_waf_checkpoint.py" capture
        exit $?
    fi

    # pass strict identifiers to the verifier
    #
    if [[ "$COMMAND" == "verify-checkpoint" ]]; then
        python3 "${SCRIPT_DIR}/isip_waf_checkpoint.py" verify "$2"
        exit $?
    fi

    # reconstruct files only in private scratch storage
    #
    python3 "${SCRIPT_DIR}/isip_waf_checkpoint.py" rehearse "$2"
    exit $?
fi

'''
    updated = original.replace(HELP_ANCHOR, HELP_ANCHOR + help_lines, 1)
    updated = updated.replace(DISPATCH_ANCHOR, dispatch + DISPATCH_ANCHOR, 1)
    # Preserve current controller permissions exactly.
    mode = stat.S_IMODE(controller.stat().st_mode)
    # Validate a temporary controller before modifying the original.
    fd, temporary = tempfile.mkstemp(prefix='.isip_wafctl.checkpoint-', dir=str(controller.parent))
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(updated)
        subprocess.run(['bash', '-n', temporary], check=True)
        # Back up original before replacing controller.
        shutil.copy2(str(controller), str(backup))
        os.chmod(temporary, mode)
        shutil.copy2(str(source), str(helper))
        os.chmod(str(helper), 0o600)
        os.replace(temporary, str(controller))
        temporary = None
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)
    # Confirm integration without invoking privileged operations.
    subprocess.run(['bash', '-n', str(controller)], check=True)
    print('[PASS] Checkpoint engine installed and WAFctl controller integrated')
    print('[PASS] Original controller backed up: {}'.format(backup))
    print('[INFO] Run checkpoint capture with sudo; no capture has occurred yet')


if __name__ == '__main__':
    # Fail on any precondition or installation error.
    try:
        main()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        print('[FAIL] {}'.format(exc), file=sys.stderr)
        sys.exit(1)

# end of file
