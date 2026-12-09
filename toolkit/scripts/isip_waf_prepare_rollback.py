#!/usr/bin/env python
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_prepare_rollback.py
#
# revision history:
# 20261106 (NE): initial Apache-only rollback package preparation.
#
# Build a private, checksummed recovery package from captured Apache
# configuration files. Validate source fingerprints and refuse overwrites.
#
# This utility never changes production configuration or service state.
# The resulting package is not a certified production rollback.
#------------------------------------------------------------------------------

# import standard libraries
#
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone

# define project paths
#
ROOT = Path(__file__).resolve().parent.parent
STAGE = ROOT / "staging"
BASE = STAGE / "production-cutover"
BACKEND = BASE / "draft-0002"
SOURCE = STAGE / "production-source"
DEST = BASE / "rollback-draft-0001"

# define the captured Apache configuration inventory
#
FILES = {
    "httpd.conf": "/etc/httpd/conf/httpd.conf",
    "ssl.conf": "/etc/httpd/conf.d/ssl.conf",
    "virtualhost.conf": "/etc/httpd/conf.d/virtualhost.conf",
}

# define the previously observed public listener configuration
#
ORIGINAL_LISTENERS = [
    "198.51.100.11:80",
    "*:443",
]

#------------------------------------------------------------------------------
# fail without modifying active services
#

def fail(message):
    raise SystemExit("[FAIL] " + message)


#------------------------------------------------------------------------------
# compute a SHA-256 fingerprint
#

def sha256(path):
    checksum = hashlib.sha256()

    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            checksum.update(chunk)

    return checksum.hexdigest()


#------------------------------------------------------------------------------
# require a private, regular, single-linked input
#

def require_file(path):
    if path.is_symlink() or not path.is_file():
        fail("Missing or linked input: " + str(path))

    information = path.stat()

    if information.st_nlink != 1:
        fail("Hard-linked input rejected: " + str(path))

    if information.st_uid != os.geteuid():
        fail("Input owned by another user: " + str(path))

    if information.st_mode & 0o077:
        fail("Input permissions are too broad: " + str(path))


#------------------------------------------------------------------------------
# verify all existing Apache backend draft checksums
#

def verify_backend():
    expected = {
        "manifest.json",
        "original/httpd.conf",
        "original/ssl.conf",
        "original/virtualhost.conf",
        "proposed/httpd.conf",
        "proposed/ssl.conf",
        "proposed/virtualhost.conf",
    }

    if BACKEND.is_symlink() or not BACKEND.is_dir():
        fail("Backend draft unavailable")

    checksum_file = BACKEND / "SHA256SUMS"

    require_file(checksum_file)

    entries = {}

    for line in checksum_file.read_text().splitlines():
        match = re.fullmatch(
            r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)",
            line,
        )

        if match is None:
            fail("Invalid backend checksum format")

        fingerprint, name = match.groups()

        if name in entries:
            fail("Duplicate backend checksum entry")

        entries[name] = fingerprint

    if set(entries) != expected:
        fail("Backend draft file inventory differs from expected inventory")

    for name in sorted(expected):
        path = BACKEND / name

        require_file(path)

        if sha256(path) != entries[name]:
            fail("Backend draft checksum mismatch: " + name)

    metadata = json.loads(
        (BACKEND / "manifest.json").read_text()
    )

    if (
        metadata.get("schema") != "isip-waf-cutover-draft-v1"
        or metadata.get("status") != "non-deployable"
        or metadata.get("apache_backend") != {
            "http": "127.0.0.1:18081",
            "https": "127.0.0.1:18443",
        }
    ):
        fail("Unexpected Apache backend draft manifest")

    return sha256(checksum_file)


#------------------------------------------------------------------------------
# confirm the captured source files match the backend draft
#

def verify_sources():
    if SOURCE.is_symlink() or not SOURCE.is_dir():
        fail("Source configuration directory unavailable")

    if SOURCE.stat().st_mode & 0o077:
        fail("Source directory permissions too broad")

    fingerprints = {}

    for name in FILES:
        captured = SOURCE / name
        original = BACKEND / "original" / name

        require_file(captured)
        require_file(original)

        captured_hash = sha256(captured)

        if captured_hash != sha256(original):
            fail("Captured source differs from backend draft: " + name)

        fingerprints[name] = captured_hash

    return fingerprints


#------------------------------------------------------------------------------
# construct an offline restoration procedure
#

def recovery_instructions():
    return """ISIP WAFctl - APACHE-ONLY RECOVERY PREPARATION
================================================

STATUS: INCOMPLETE / NOT CERTIFIED FOR PRODUCTION

Purpose
-------
Preserve the original Apache configuration files so an authorized
administrator can restore the Apache-only deployment after a WAF
cutover.

Included configuration snapshots
--------------------------------
httpd.conf
ssl.conf
virtualhost.conf

These files were captured before the cutover preparation work.

Requirements before any production restoration
-----------------------------------------------
1. Establish that the original snapshots match the live Apache
   configuration at the approved change baseline.

2. Capture and verify the complete Apache configuration include
   tree and relevant systemd overrides.

3. Document current Nginx and Anubis service identities, their
   public listener ownership, and their shutdown requirements.

4. Establish safe ordering for relinquishing public HTTP/HTTPS
   listeners and restoring the original Apache listener settings.

5. Validate the restored Apache configuration before restarting
   or reloading the appropriate services.

6. Verify public HTTP/HTTPS listener ownership, certificates,
   virtual-host behavior, application routes, and downloads.

7. Rehearse the entire procedure in an isolated environment
   before relying on it in production.

Safety restrictions
-------------------
Do not blindly copy the snapshots into /etc/httpd.

Do not stop or kill unrelated Nginx instances.

Do not assume the three captured files represent the complete
Apache service configuration.

Do not infer successful restoration from a successful service
restart alone.

Do not run a production cutover without supervisor approval.

No production actions are performed by this package.
"""


#------------------------------------------------------------------------------
# construct the private recovery package
#

def publish(fingerprints, backend_hash):
    if BASE.is_symlink() or not BASE.is_dir():
        fail("Cutover staging directory unavailable")

    if DEST.exists() or DEST.is_symlink():
        fail("Rollback draft already exists; refusing overwrite")

    temporary = Path(
        tempfile.mkdtemp(
            prefix=".rollback-draft-",
            dir=str(BASE),
        )
    )

    try:
        originals = temporary / "original"

        originals.mkdir(mode=0o700)

        # Preserve the captured original Apache configurations.
        #
        for name in FILES:
            shutil.copyfile(
                SOURCE / name,
                originals / name,
            )

        # Record the exact source files and fingerprints.
        #
        records = {}

        for name, installed_path in FILES.items():
            records[name] = {
                "installed_path": installed_path,
                "captured_sha256": fingerprints[name],
                "verified_against_live_at_cutover": False,
            }

        # Define the status of the recovery package.
        #
        manifest = {
            "schema": "isip-waf-rollback-draft-v1",
            "status": "incomplete-not-certified",
            "created_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "backend_draft": "draft-0002",
            "backend_checksums_sha256": backend_hash,
            "original_listeners_observed": ORIGINAL_LISTENERS,
            "configuration_snapshots": records,
            "apache_only_recovery_certified": False,
            "full_include_tree_captured": False,
            "authorized_to_modify_production": False,
            "missing_requirements": [
                "Verify snapshots against installed Apache files",
                "Capture complete Apache configuration dependency tree",
                "Record service ownership and systemd overrides",
                "Prepare and validate public listener transfer sequence",
                "Rehearse complete Apache-only restoration",
                "Verify hostname, certificate and application parity",
                "Obtain explicit maintenance authorization",
            ],
        }

        # Write the structured rollback metadata.
        #
        (temporary / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n"
        )

        # Store the recovery requirements without executing them.
        #
        (temporary / "RECOVERY.txt").write_text(
            recovery_instructions()
        )

        # Fingerprint all package contents except SHA256SUMS itself.
        #
        names = [
            "manifest.json",
            "RECOVERY.txt",
        ]

        for name in FILES:
            names.append("original/" + name)

        (temporary / "SHA256SUMS").write_text(
            "".join(
                "{}  {}\n".format(
                    sha256(temporary / name),
                    name,
                )
                for name in sorted(names)
            )
        )

        # Restrict access to the local recovery artifacts.
        #
        for path in temporary.rglob("*"):
            os.chmod(
                str(path),
                0o700 if path.is_dir() else 0o600,
            )

        # Refuse replacement of an existing rollback package.
        #
        if DEST.exists() or DEST.is_symlink():
            fail("Rollback draft appeared during preparation")

        temporary.rename(DEST)

    finally:
        if temporary.exists():
            shutil.rmtree(str(temporary))

    print("[PASS] Apache rollback draft created: " + str(DEST))
    print("[PASS] Original Apache snapshots agree with backend draft")
    print("[PASS] Recovery package SHA-256 inventory generated")
    print("[INFO] Original public listeners recorded")
    print("[BLOCKED] Complete configuration and rollback rehearsal required")
    print("[BLOCKED] No production services or configuration changed")


#------------------------------------------------------------------------------
# execute non-root recovery package preparation
#

def main():
    if os.geteuid() == 0:
        fail("Do not run as root")

    if len(sys.argv) != 1:
        fail("Usage: python3 isip_waf_prepare_rollback.py")

    if DEST.exists() or DEST.is_symlink():
        fail("Rollback draft already exists")

    backend_hash = verify_backend()

    fingerprints = verify_sources()

    publish(fingerprints, backend_hash)

    return 0


#------------------------------------------------------------------------------
# main entry point
#

if __name__ == "__main__":
    sys.exit(main())

# end of file
