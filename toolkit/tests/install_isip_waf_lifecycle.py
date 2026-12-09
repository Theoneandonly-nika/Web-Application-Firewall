#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/tests/install_isip_waf_lifecycle.py
#
# revision history:
#
# 20261107 (NE): integrate activation and rollback preflights into WAFctl
#
# Install only the non-operational lifecycle gate commands. Refuse any
# controller drift, existing target scripts, or conflicting backups.

# Import filesystem permissions and atomic replacement support.
import os
# Import strict file paths.
from pathlib import Path
# Import process validation.
import subprocess
# Import protected temporary-file support.
import tempfile
# Import exact command arguments.
import sys
# Import preservation of file metadata.
import shutil

# Require the project root and both reviewed helper paths.
if len(sys.argv) != 4:
    # Explain the expected inputs.
    sys.exit('usage: install_isip_waf_lifecycle.py ROOT ACTIVATE_SCRIPT ROLLBACK_SCRIPT')

# Resolve the trusted project root.
root = Path(sys.argv[1]).resolve()
# Preserve source identity to reject symbolic links.
source_activate = Path(sys.argv[2]).absolute()
# Preserve source identity to reject symbolic links.
source_rollback = Path(sys.argv[3]).absolute()
# Locate the existing controller.
controller = root / 'scripts' / 'isip_wafctl.sh'
# Locate the installed activation gate.
target_activate = root / 'scripts' / 'isip_waf_activate.sh'
# Locate the installed rollback gate.
target_rollback = root / 'scripts' / 'isip_waf_rollback.sh'
# Locate the one-time backup of the exact previous controller.
backup = root / 'scripts' / 'isip_wafctl.sh.before-lifecycle'
# Define the existing unsupported-command anchor.
anchor = '# report unsupported commands\n#\n'
# Define the existing help-command anchor.
help_anchor = '    # display the help command\n    #\n'
# Define the existing revision-history anchor.
revision_anchor = '# revision history:\n#\n'

# Define explicit argument-checked non-operational command dispatch.
dispatch = '''# validate production activation readiness without deploying
#
if [[ "$COMMAND" == "activate" ]]; then

    # require an explicit release and production destination
    #
    if [[ $# -ne 3 ]]; then
        # refuse malformed activation requests
        #
        echo 'usage: isip_wafctl.sh activate <release-id> production' >&2
        # return input failure
        #
        exit 1
    fi

    # invoke only the dedicated read-only activation preflight
    #
    run_utility "${SCRIPT_DIR}/isip_waf_activate.sh" "$2" "$3"

    # preserve the preflight result
    #
    exit $?
fi

# validate production rollback readiness without touching services
#
if [[ "$COMMAND" == "rollback" ]]; then

    # require an explicit checkpoint and production destination
    #
    if [[ $# -ne 3 ]]; then
        # refuse malformed rollback requests
        #
        echo 'usage: isip_wafctl.sh rollback <checkpoint-id> production' >&2
        # return input failure
        #
        exit 1
    fi

    # invoke only the dedicated read-only rollback preflight
    #
    run_utility "${SCRIPT_DIR}/isip_waf_rollback.sh" "$2" "$3"

    # preserve the preflight result
    #
    exit $?
fi

'''

# Define concise help output for the new commands.
help_addition = '''    # display production activation preflight
    #
    printf '%-29s %s\\n' 'activate <id> production' 'Check activation gates; no changes'

    # display production rollback preflight
    #
    printf '%-29s %s\\n' 'rollback <id> production' 'Check recovery gates; no changes'

'''

# Keep a regular-file predicate for each protected input.
def regular(path):
    # Never accept links, special files, or hard-linked input.
    return path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1

# Only install from an actual project directory.
if not root.is_dir() or (root / 'scripts').is_symlink():
    # Reject malformed project roots.
    sys.exit('[FAIL] Invalid project directory')

# Require a safe existing controller.
if not regular(controller):
    # Reject controller tampering or absent files.
    sys.exit('[FAIL] Expected a regular non-linked controller')

# Require both reviewed helper files.
if not regular(source_activate) or not regular(source_rollback):
    # Reject missing or linked helper sources.
    sys.exit('[FAIL] Source helpers must be regular non-linked files')

# Never overwrite an existing helper or backup.
if any(path.exists() or path.is_symlink() for path in (target_activate, target_rollback, backup)):
    # Preserve prior deployment state.
    sys.exit('[FAIL] One or more installed helpers or backups already exist')

# Require the existing promotion command before extending the lifecycle.
original = controller.read_text()
# Refuse the wrong controller version or duplicate commands.
if original.count('if [[ "$COMMAND" == "promote" ]]') != 1:
    # Reject unknown command implementations.
    sys.exit('[FAIL] Expected installed promote command exactly once')

# Check all injection anchors exactly once.
if any(original.count(value) != 1 for value in (anchor, help_anchor, revision_anchor)):
    # Refuse unexpected controller layout.
    sys.exit('[FAIL] Controller source layout has changed')

# Refuse a second copy of either dispatch.
if 'if [[ "$COMMAND" == "activate" ]]' in original or 'if [[ "$COMMAND" == "rollback" ]]' in original:
    # Prevent duplicate routing.
    sys.exit('[FAIL] Lifecycle commands already present')

# Add help entries ahead of the existing help entry.
updated = original.replace(help_anchor, help_addition + help_anchor, 1)
# Add each safe dispatcher ahead of unknown-command fallback.
updated = updated.replace(anchor, dispatch + anchor, 1)
# Document the change without rewriting the original header.
updated = updated.replace(revision_anchor, revision_anchor + '# 20261107 (NE): integrated fail-closed activate and rollback preflights\n#\n', 1)

# Validate both stand-alone shell helpers.
for source in (source_activate, source_rollback):
    # Reject malformed Bash before any write.
    subprocess.check_call(['bash', '-n', str(source)])

# Create a temporary unpublished updated controller.
fd, temporary_name = tempfile.mkstemp(prefix='.isip_wafctl.lifecycle.', dir=str(controller.parent))
# Close the protected descriptor before writing the updated source.
os.close(fd)
# Preserve temporary path until atomic replacement.
temporary = Path(temporary_name)
# Track only files created by the installer for safe cleanup.
created = []

# Validate and publish the integration without operating system services.
try:
    # Save the updated controller in its temporary location.
    temporary.write_text(updated)
    # Preserve existing file mode.
    os.chmod(str(temporary), controller.stat().st_mode & 0o777)
    # Validate the entire modified controller.
    subprocess.check_call(['bash', '-n', str(temporary)])
    # Keep a backup of the existing controller before publication.
    shutil.copy2(str(controller), str(backup))
    # Record the new backup for failure cleanup.
    created.append(backup)
    # Copy the reviewed activation source without executing it.
    shutil.copyfile(str(source_activate), str(target_activate))
    # Record the installed activation helper.
    created.append(target_activate)
    # Restrict activation helper permissions.
    os.chmod(str(target_activate), 0o700)
    # Copy the reviewed rollback source without executing it.
    shutil.copyfile(str(source_rollback), str(target_rollback))
    # Record the installed rollback helper.
    created.append(target_rollback)
    # Restrict rollback helper permissions.
    os.chmod(str(target_rollback), 0o700)
    # Publish the validated controller with one rename.
    os.replace(str(temporary), str(controller))
    # Mark publication complete so cleanup does not remove the backup.
    temporary = None
except BaseException:
    # Remove only files created by this failed installer.
    for path in reversed(created):
        # Avoid following any replacement links.
        if path.exists() or path.is_symlink():
            # Remove only the failed, unpublished installation files.
            path.unlink()
    # Preserve the original error for diagnosis.
    raise
finally:
    # Delete temporary controller if it has not been published.
    if temporary is not None and temporary.exists():
        # Remove the unpublished controller.
        temporary.unlink()

# Confirm the expected controller changes.
print('[PASS] Controller syntax and lifecycle dispatch validated')
# Confirm both non-operational helpers were installed.
print('[PASS] Read-only activate and rollback helpers installed')
# Report the preserved original controller.
print('[PASS] Previous controller saved to {}'.format(backup))
# Clarify the absence of production activity.
print('[PASS] No production files, services, listeners, or firewall rules modified')

# end of file
