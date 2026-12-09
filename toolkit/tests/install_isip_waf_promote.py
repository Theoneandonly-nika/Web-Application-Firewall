#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/install_isip_waf_promote.py
#
# revision history:
#
# 20261107 (NE): safely integrate production promotion gate into controller
#
# Install the reviewed helper and insert only the required controller command.
# Refuse unexpected source and preserve the original controller as a backup.

# Import file and permission handling.
import os
# Import path support.
from pathlib import Path
# Import shell syntax checks.
import subprocess
# Import file copying.
import shutil
# Import temporary-file support.
import tempfile
# Import argument parsing.
import sys

# Enforce the input contract.
if len(sys.argv) != 3:
    sys.exit('usage: install_isip_waf_promote.py PROJECT_ROOT PROMOTE_SCRIPT')

# Locate the exact project root.
root = Path(sys.argv[1]).resolve()
# Locate the supplied helper without resolving away symlinks.
supplied = Path(sys.argv[2]).absolute()
# Locate the existing controller.
controller = root / 'scripts' / 'isip_wafctl.sh'
# Locate the installed helper.
helper = root / 'scripts' / 'isip_waf_promote.sh'
# Locate a predictable, protected backup.
backup = root / 'scripts' / 'isip_wafctl.sh.before-promote'
# Define one exact dispatch insertion anchor.
anchor = '# report unsupported commands\n#\n'
# Define one exact help insertion anchor.
help_anchor = '    # display release verification\n    #\n'
# Define a fail-closed command dispatcher.
dispatch = '''# assess release promotion without changing production
#
if [[ "$COMMAND" == "promote" ]]; then

    # require an existing release and the production destination
    #
    if [[ $# -ne 3 ]]; then

        # reject invalid invocations
        #
        printf 'error: usage: %s promote <release-id> production\\n' "${0##*/}" >&2

        # terminate with failure
        #
        exit 1
    fi

    # delegate to the read-only verified-release promotion gate
    #
    run_utility "${SCRIPT_DIR}/isip_waf_promote.sh" "$2" "$3"

    # preserve the gate exit status
    #
    exit $?
fi

'''
# Require a safe regular controller file.
if not controller.is_file() or controller.is_symlink() or controller.stat().st_nlink != 1:
    sys.exit('[FAIL] Controller is missing, linked, or not a regular private file')
# Refuse to overwrite a prior backup.
if backup.exists() or backup.is_symlink():
    sys.exit('[FAIL] Existing backup; inspect it before rerunning')
# Reject an existing destination helper.
if helper.exists() or helper.is_symlink():
    sys.exit('[FAIL] Promotion helper already exists; no files changed')
# Refuse a linked or absent supplied helper.
if not supplied.is_file() or supplied.is_symlink():
    sys.exit('[FAIL] Helper source must be a regular non-symlink file')
# Read the installed controller.
original = controller.read_text()
# Check that the exact insertion anchors occur once.
if original.count(anchor) != 1 or original.count(help_anchor) != 1:
    sys.exit('[FAIL] Unexpected controller layout; no files changed')
# Refuse duplicate command implementations.
if 'if [[ "$COMMAND" == "promote" ]]' in original:
    sys.exit('[FAIL] Promote command is already present')
# Add promotion documentation alongside release verification.
updated = original.replace(help_anchor, '''    # display production promotion readiness
    #
    printf '%-29s %s\\n' 'promote <id> production' 'Verify readiness; fail closed'

''' + help_anchor, 1)
# Add dispatch before the unknown-command branch.
updated = updated.replace(anchor, dispatch + anchor, 1)
# Annotate the new controller revision.
revision = '# revision history:\n#\n'
# Require the existing revision header.
if updated.count(revision) != 1:
    sys.exit('[FAIL] Unexpected revision header; no files changed')
# Record the newest modification.
updated = updated.replace(revision, revision + '# 20261107 (NE): integrated fail-closed release promotion gate\n#\n', 1)
# Ensure the helper itself is syntactically valid.
subprocess.check_call(['bash', '-n', str(supplied)])
# Write a private temporary candidate controller.
fd, temporary = tempfile.mkstemp(prefix='.isip_wafctl.promote.', dir=str(controller.parent))
# Close the newly allocated descriptor.
os.close(fd)
# Keep track of whether the helper has been copied.
helper_created = False
# Validate everything before replacing the installed controller.
try:
    # Save the changed controller to a private file.
    Path(temporary).write_text(updated)
    # Preserve original access permissions.
    os.chmod(temporary, controller.stat().st_mode & 0o777)
    # Verify that the changed script is valid Bash.
    subprocess.check_call(['bash', '-n', temporary])
    # Save the original controller before committing.
    shutil.copy2(str(controller), str(backup))
    # Copy the reviewed helper into the scripts directory.
    shutil.copyfile(str(supplied), str(helper))
    # Record that the helper is owned by this installer.
    helper_created = True
    # Restrict access to the helper.
    os.chmod(str(helper), 0o700)
    # Atomically replace the controller only after preflight checks.
    os.replace(temporary, str(controller))
    # Clear the temporary file after successful replacement.
    temporary = None
except BaseException:
    # Remove only the helper created by this installer on failure.
    if helper_created and helper.exists():
        helper.unlink()
    # Propagate the failure.
    raise
finally:
    # Remove an unpublished temporary controller.
    if temporary and os.path.exists(temporary):
        os.unlink(temporary)
# Report the installed files.
print('[PASS] Promotion readiness gate installed')
# Report preserved controller source.
print('[PASS] Original controller backed up:', backup)
# Report the critical safety property.
print('[PASS] No production service or system configuration modified')
# end of file
