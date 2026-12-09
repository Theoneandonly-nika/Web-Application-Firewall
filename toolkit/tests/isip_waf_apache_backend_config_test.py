#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: tests/isip_waf_apache_backend_config_test.py
#
# revision history:
# 20261110 (NE): initial isolated backend configuration test.
#
# purpose:
# Validate proposed Apache backend configuration with real modules and
# included files without starting a server or editing production files.
#

# Import standard libraries.
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Define the installed Apache configuration tree.
APACHE_ROOT = Path('/etc/httpd')

# Define the project root.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Define the proposed backend configuration directory.
PROPOSED = (
    PROJECT_ROOT
    / 'staging'
    / 'production-cutover'
    / 'draft-0002'
    / 'proposed'
)

# Define the expected private listeners.
EXPECTED_LISTENERS = {
    '127.0.0.1:18081',
    '127.0.0.1:18443',
}

# Define the configuration files being replaced.
REPLACEMENTS = {
    'httpd.conf': 'conf/httpd.conf',
    'ssl.conf': 'conf.d/ssl.conf',
    'virtualhost.conf': 'conf.d/virtualhost.conf',
}


# Copy an Apache configuration directory without following symlinks.
def copy_config(source, destination):
    if not source.is_dir():
        raise RuntimeError('Missing Apache directory: {}'.format(source))

    shutil.copytree(str(source), str(destination), symlinks=True)


# Validate the active Listen directives in the staged configuration.
def validate_listeners(root):
    listeners = []

    for folder in ('conf', 'conf.d', 'conf.modules.d'):
        for path in (root / folder).rglob('*.conf'):
            for number, line in enumerate(
                path.read_text(errors='replace').splitlines(),
                1
            ):
                match = re.match(
                    r'^\s*Listen\s+(\S+)',
                    line,
                    re.IGNORECASE
                )

                if match:
                    value = match.group(1).strip()

                    if value not in EXPECTED_LISTENERS:
                        raise RuntimeError(
                            'Unexpected Listen directive: {}:{} {}'.format(
                                path, number, value
                            )
                        )

                    listeners.append(value)

    if set(listeners) != EXPECTED_LISTENERS:
        raise RuntimeError(
            'Expected private listeners {}, found {}'.format(
                sorted(EXPECTED_LISTENERS),
                listeners
            )
        )

    print('[PASS] Only expected private Listen directives found')


# Run an installed Apache diagnostic command.
def run_apache(root, argument):
    command = [
        '/usr/sbin/httpd',
        '-d', str(root),
        '-f', str(root / 'conf' / 'httpd.conf'),
        argument,
    ]

    print('[INFO] Running Apache {}'.format(argument), flush=True)

    result = subprocess.run(command)

    if result.returncode != 0:
        raise RuntimeError(
            'Apache {} failed with exit {}'.format(
                argument, result.returncode
            )
        )


# Run the isolated test.
def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run with sudo')

    for filename in REPLACEMENTS:
        if not (PROPOSED / filename).is_file():
            raise RuntimeError(
                'Missing proposed file: {}'.format(filename)
            )

    # Create a private directory owned by root.
    with tempfile.TemporaryDirectory(
        prefix='isip-waf-apache-config-'
    ) as directory:
        root = Path(directory)

        # Copy real Apache configuration inputs.
        for folder in ('conf', 'conf.d', 'conf.modules.d'):
            copy_config(
                APACHE_ROOT / folder,
                root / folder
            )

        # Point module loading at the existing installed modules.
        (root / 'modules').symlink_to(
            (APACHE_ROOT / 'modules').resolve()
        )

        # Supply private log and state directories.
        (root / 'logs').mkdir()
        (root / 'run').mkdir()

        # Replace copied files with the proposed backend versions.
        for filename, relative_path in REPLACEMENTS.items():
            destination = root / relative_path

            if destination.is_symlink():
                destination.unlink()

            shutil.copyfile(
                str(PROPOSED / filename),
                str(destination)
            )

        # Redirect ServerRoot into the isolated tree.
        main_config = root / 'conf' / 'httpd.conf'
        content = main_config.read_text()

        updated, count = re.subn(
            r'(?m)^\s*ServerRoot\s+["\']?/etc/httpd["\']?\s*$',
            'ServerRoot "{}"'.format(root),
            content
        )

        if count != 1:
            raise RuntimeError(
                'Expected exactly one ServerRoot directive'
            )

        main_config.write_text(updated)

        # Refuse unexpected listener declarations.
        validate_listeners(root)

        # Validate the complete Apache configuration.
        run_apache(root, '-t')

        # Inspect resolved Apache virtual hosts.
        run_apache(root, '-S')

        print('[PASS] Isolated Apache configuration diagnostics passed')
        print('[PASS] Production configuration files unchanged')
        print('[INFO] No Apache process was started')

    return 0


# Report any failure without running additional tests.
if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('[FAIL] {}'.format(error), file=sys.stderr)
        sys.exit(1)

# end of file
