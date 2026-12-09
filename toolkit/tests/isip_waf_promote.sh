#!/bin/bash
# Public reference export: identifiers and deployment pins normalized.
#
# file: /home/example-user/isip_waf/scripts/isip_waf_promote.sh
#
# revision history:
#
# 20261107 (NE): initial fail-closed production promotion release gate
#
# Assess an existing checksummed release for promotion to production.
# Never install configurations, alter services, create deployment state,
# or transform a non-deployable snapshot into a deployable release.
#
# Exit statuses: 0 is deliberately unavailable in this release format;
# 1 means invalid input or failed verification; 2 means valid but blocked.
# end of description

# Reject unset variables and failed pipeline commands.
set -euo pipefail

# Locate the trusted project directory.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Locate the project root.
ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

# Set the independent release verifier path.
VERIFY_SCRIPT="${SCRIPT_DIR}/isip_waf_release_verify.sh"

# Set the production promotion planner path.
PLAN_SCRIPT="${SCRIPT_DIR}/isip_waf_plan_promotion.sh"

# Enforce the exact supported argument count.
if [[ $# -ne 2 ]]; then
    # Explain the supported invocation.
    echo 'usage: isip_waf_promote.sh <release-id> production' >&2
    # Reject the invocation.
    exit 1
fi

# Preserve the supplied release identifier.
RELEASE_ID="$1"

# Preserve the supplied destination name.
DESTINATION="$2"

# Enforce the release ID schema before using it in any path.
if [[ ! "$RELEASE_ID" =~ ^release-[A-Za-z0-9_-]+$ ]]; then
    # Reject path traversal and malformed release names.
    echo '[FAIL] Invalid release identifier' >&2
    # End with input failure.
    exit 1
fi

# Reject all destinations other than production.
if [[ "$DESTINATION" != "production" ]]; then
    # Report unsupported destination.
    echo '[FAIL] Destination must be production' >&2
    # End with input failure.
    exit 1
fi

# Require the trusted release verifier.
if [[ ! -f "$VERIFY_SCRIPT" || ! -r "$VERIFY_SCRIPT" || -L "$VERIFY_SCRIPT" ]]; then
    # Refuse promotion without the verifier.
    echo '[FAIL] Release verifier unavailable' >&2
    # End with dependency failure.
    exit 1
fi

# Require the trusted promotion planner.
if [[ ! -f "$PLAN_SCRIPT" || ! -r "$PLAN_SCRIPT" || -L "$PLAN_SCRIPT" ]]; then
    # Refuse promotion without the planner.
    echo '[FAIL] Promotion planner unavailable' >&2
    # End with dependency failure.
    exit 1
fi

# Announce the read-only readiness assessment.
echo 'ISIP WAF PRODUCTION PROMOTION GATE'

# Display the intended release.
echo "Release: ${RELEASE_ID}"

# Display the intended destination.
echo "Destination: ${DESTINATION}"

# Verify the release using the existing full inventory and evidence checks.
if ! bash "$VERIFY_SCRIPT" "$RELEASE_ID"; then
    # Block on failed hashes, malformed metadata, or incomplete regression evidence.
    echo '[FAIL] Release integrity or regression verification failed' >&2
    # End with verification failure.
    exit 1
fi

# Locate the previously verified release metadata.
MANIFEST="${ROOT}/releases/${RELEASE_ID}/manifest.json"

# Parse only the fixed metadata fields; do not evaluate release data as code.
CANDIDATE="$(python3 - "$MANIFEST" "$RELEASE_ID" <<'PY'
# Import structured-data support.
import json
# Import path support.
from pathlib import Path
# Import safe identity validation.
import re
# Import argument and exit controls.
import sys
# Locate the checked metadata file.
path = Path(sys.argv[1])
# Reject a linked metadata file.
if path.is_symlink() or not path.is_file():
    sys.exit(1)
# Load a bounded known JSON object.
if path.stat().st_size > 1024 * 1024:
    sys.exit(1)
# Parse the JSON metadata.
try:
    record = json.loads(path.read_text())
except (OSError, ValueError):
    sys.exit(1)
# Require the existing release format.
if not isinstance(record, dict) or record.get('schema') != 'isip-waf-release-v1':
    sys.exit(1)
# Reject metadata referring to a different release.
if record.get('release_id') != sys.argv[2]:
    sys.exit(1)
# Restrict the candidate to a safe literal name.
candidate = record.get('candidate')
# Fail when no safe candidate identity is recorded.
if not isinstance(candidate, str) or re.fullmatch(r'[A-Za-z0-9_-]+', candidate) is None:
    sys.exit(1)
# Return only the candidate identity, not executable content.
print(candidate)
PY
)" || {
    # Refuse a missing or malformed candidate identity.
    echo '[FAIL] Release metadata identity could not be loaded' >&2
    # End with metadata failure.
    exit 1
}

# Ensure the released candidate is not an empty string.
if [[ -z "$CANDIDATE" ]]; then
    # Refuse empty candidate identifiers.
    echo '[FAIL] Empty candidate identity' >&2
    # End with metadata failure.
    exit 1
fi

# Run the existing advisory production assessment.
if bash "$PLAN_SCRIPT" "$CANDIDATE" "$DESTINATION"; then
    # Record that the planner reported no blockers.
    echo '[INFO] Advisory planner returned success'
else
    # Preserve an informational statement without suppressing safety blockers.
    echo '[BLOCKED] Production promotion planner has unresolved requirements'
fi

# State the hard restriction in the existing release schema.
echo '[BLOCKED] Release v1 snapshots are explicitly non-deployable'

# State that the existing planner is advisory, not approval evidence.
echo '[BLOCKED] No deployable bundle, authorized cutover, or rollback checkpoint is established'

# Confirm no host changes were requested by this tool.
echo '[INFO] No production files, services, listeners, or firewall rules changed'

# Return a distinct blocked status even if advisory checks someday pass.
exit 2

# end of file
