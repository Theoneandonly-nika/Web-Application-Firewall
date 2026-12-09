#!/usr/bin/env python
# Public reference export: identifiers and deployment pins normalized.
#
# file: isip_waf/scripts/isip_waf_prepare_backend.py
#
# revision history:
# 20261106 (NE): initial offline Apache backend preparation.
#
# Create a private production cutover draft from captured Apache files.
# Preserve originals and prepare new private backend listener bindings.
#
# Never modify active configurations or restart services.
# Never interpret a generated draft as an approved deployment.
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

# initialize project paths and proposed backend ports
#
ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "staging" / "production-source"
BASE = ROOT / "staging" / "production-cutover"
DEST = BASE / "draft-0002"

# define the proposed backend endpoints
#
HTTP_BACKEND = "127.0.0.1:18081"
HTTPS_BACKEND = "127.0.0.1:18443"

# define the required Apache files
#
FILES = (
    "httpd.conf",
    "ssl.conf",
    "virtualhost.conf",
)

#------------------------------------------------------------------------------
# report errors and refuse unsafe operation
#

def fail(message):
    raise SystemExit("[FAIL] " + message)


#------------------------------------------------------------------------------
# compute a file fingerprint
#

def digest(path):
    value = hashlib.sha256()

    with path.open("rb") as stream:
        for block in iter(
            lambda: stream.read(1024 * 1024),
            b"",
        ):
            value.update(block)

    return value.hexdigest()


#------------------------------------------------------------------------------
# replace exactly the expected number of directives
#

def replace_checked(source, pattern, replacement, count, label):
    result, actual = re.subn(
        pattern,
        replacement,
        source,
        flags=re.MULTILINE,
    )

    if actual != count:
        fail(
            "{}: expected {} directive(s), found {}".format(
                label,
                count,
                actual,
            )
        )

    return result


#------------------------------------------------------------------------------
# prepare the Apache core configuration
#

def prepare_httpd(source):
    return replace_checked(
        source,
        r"^[ \t]*Listen[ \t]+198\.51\.100\.11:80[ \t]*$",
        "Listen " + HTTP_BACKEND,
        1,
        "HTTP listener",
    )


#------------------------------------------------------------------------------
# prepare the Apache HTTPS configuration
#

def prepare_ssl(source):
    result = replace_checked(
        source,
        r"^[ \t]*Listen[ \t]+443[ \t]+https[ \t]*$",
        "Listen " + HTTPS_BACKEND + " https",
        1,
        "HTTPS listener",
    )

    result = replace_checked(
        result,
        r"<VirtualHost[ \t]+_default_:443[ \t]*>",
        "<VirtualHost _default_:18443>",
        1,
        "Default HTTPS virtual host",
    )

    return result


#------------------------------------------------------------------------------
# preserve application logic while remapping virtual-host ports
#

def prepare_virtualhosts(source):
    http_pattern = r"<VirtualHost[ \t]+\*:80[ \t]*>"
    https_pattern = r"<VirtualHost[ \t]+\*:443[ \t]*>"

    http_count = len(re.findall(http_pattern, source))
    https_count = len(re.findall(https_pattern, source))

    if http_count == 0 or https_count == 0:
        fail("Expected HTTP and HTTPS virtual hosts are missing.")

    result = re.sub(
        http_pattern,
        "<VirtualHost *:18081>",
        source,
    )

    result = re.sub(
        https_pattern,
        "<VirtualHost *:18443>",
        result,
    )

    # Refuse additional vhost formats requiring manual review.
    #
    total = len(re.findall(r"<VirtualHost\b", source))

    if total != http_count + https_count:
        fail("Unrecognized virtual-host binding detected.")

    return result, http_count, https_count


#------------------------------------------------------------------------------
# validate captured inputs
#

def read_inputs():
    result = {}

    for name in FILES:
        path = SOURCE / name

        if path.is_symlink() or not path.is_file():
            fail("Missing or linked source: " + name)

        if path.stat().st_nlink != 1:
            fail("Hard-linked source rejected: " + name)

        result[name] = path.read_text()

    return result


#------------------------------------------------------------------------------
# write a private, non-deployable draft
#

def publish(original, proposed, counts):
    if BASE.is_symlink():
        fail("Cutover staging directory is a symlink.")

    BASE.mkdir(mode=0o700, parents=True, exist_ok=True)

    if DEST.exists() or DEST.is_symlink():
        fail("Draft already exists; refusing overwrite.")

    temporary = Path(
        tempfile.mkdtemp(
            prefix=".draft-0002.",
            dir=str(BASE),
        )
    )

    try:
        original_dir = temporary / "original"
        proposed_dir = temporary / "proposed"

        original_dir.mkdir(mode=0o700)
        proposed_dir.mkdir(mode=0o700)

        # Keep exact original file bytes for comparison and restoration.
        #
        for name in FILES:
            shutil.copyfile(
                SOURCE / name,
                original_dir / name,
            )

            (proposed_dir / name).write_text(
                proposed[name]
            )

        # Record the draft's intended transformation.
        #
        manifest = {
            "schema": "isip-waf-cutover-draft-v1",
            "status": "non-deployable",
            "created_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "apache_backend": {
                "http": HTTP_BACKEND,
                "https": HTTPS_BACKEND,
            },
            "virtualhosts": counts,
            "requires_review": [
                "Other Apache configuration includes",
                "Private backend port availability",
                "Apache complete syntax and vhost verification",
                "Backend TLS, SNI, and certificate verification",
                "Host, scheme, redirects, and application behavior",
                "Production Nginx certificates and routing",
                "Anubis configuration and application exemptions",
                "Independent Apache-only rollback rehearsal",
                "Supervisor authorization",
            ],
        }

        (temporary / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n"
        )

        # Fingerprint all generated and captured files.
        #
        names = [
            "manifest.json",
        ]

        for directory in ("original", "proposed"):
            for name in FILES:
                names.append(directory + "/" + name)

        checksums = []

        for name in sorted(names):
            checksums.append(
                "{}  {}\n".format(
                    digest(temporary / name),
                    name,
                )
            )

        (temporary / "SHA256SUMS").write_text(
            "".join(checksums)
        )

        # Explain the status and safety limits.
        #
        (temporary / "README.txt").write_text(
            "ISIP WAFctl production cutover draft\n"
            "====================================\n"
            "Status: NON-DEPLOYABLE\n\n"
            "original/: captured Apache configuration files\n"
            "proposed/: private backend binding candidates\n"
            "manifest.json: unresolved deployment requirements\n"
            "SHA256SUMS: local consistency fingerprints\n\n"
            "This is not a complete Apache configuration tree.\n"
            "The originals must be verified against the installed\n"
            "files before any eventual restoration procedure.\n"
            "No service files or public listeners were modified.\n"
            "Do not install these files without complete validation.\n"
        )

        # Restrict all draft file permissions.
        #
        for path in temporary.rglob("*"):
            if path.is_file():
                os.chmod(str(path), 0o600)
            elif path.is_dir():
                os.chmod(str(path), 0o700)

        # Publish the draft without replacing an existing draft.
        #
        if DEST.exists() or DEST.is_symlink():
            fail("Destination appeared during preparation.")

        temporary.rename(DEST)

    finally:
        # Remove only unpublished temporary content.
        #
        if temporary.exists():
            shutil.rmtree(str(temporary))

    print("[PASS] Apache backend draft prepared.")
    print("[INFO] Destination: {}".format(DEST))
    print("[INFO] Original configuration snapshots preserved.")
    print("[INFO] Proposed HTTP backend: {}".format(HTTP_BACKEND))
    print("[INFO] Proposed HTTPS backend: {}".format(HTTPS_BACKEND))
    print("[BLOCKED] Draft is not authorized for installation.")


#------------------------------------------------------------------------------
# execute private offline configuration preparation
#

def main():
    if os.geteuid() == 0:
        fail("Run as the unprivileged WAF project user.")

    if len(sys.argv) != 1:
        fail("Usage: isip_waf_prepare_backend.py")

    if SOURCE.is_symlink() or not SOURCE.is_dir():
        fail("Production source snapshot directory unavailable.")

    if not (SOURCE.stat().st_mode & 0o077) == 0:
        fail("Source snapshot directory permissions are too broad.")

    if DEST.exists() or DEST.is_symlink():
        fail("Draft 0002 already exists.")

    original = read_inputs()

    proposed = {}

    proposed["httpd.conf"] = prepare_httpd(
        original["httpd.conf"]
    )

    proposed["ssl.conf"] = prepare_ssl(
        original["ssl.conf"]
    )

    (
        proposed["virtualhost.conf"],
        http_count,
        https_count,
    ) = prepare_virtualhosts(
        original["virtualhost.conf"]
    )

    counts = {
        "http": http_count,
        "https": https_count,
    }

    publish(original, proposed, counts)

    print("[PASS] HTTP virtual hosts transformed:", http_count)
    print("[PASS] HTTPS virtual hosts transformed:", https_count)

    return 0


#------------------------------------------------------------------------------
# main entry point
#

if __name__ == "__main__":
    sys.exit(main())

# end of file
