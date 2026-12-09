#!/usr/bin/env python3
# Public reference export: identifiers and deployment pins normalized.
#
# file: research/cli.py
#
# revision history:
# 20261119 (NE): Add Research CLI and bounded source inventory.
#
# Inspect available traffic sources and emit reproducible metadata for later
# collectors. Run through WAFctl or invoke this file directly with Python 3.6+.
#

# Use standard libraries so the first Research command needs no extra packages.
#
import argparse
import datetime
import fnmatch
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

# Describe the initial sources used by the installed WAF architecture.
#
FILES = (
    '/etc/isip-waf/nginx.conf',
    '/etc/isip-waf/nginx.next.conf',
    '/etc/isip-waf/anubis.env',
    '/etc/logrotate.conf',
    '/etc/logrotate.d/nginx',
    '/etc/logrotate.d/httpd',
    '/etc/logrotate.d/fail2ban',
)
LOGS = (
    ('nginx-access', '/var/log/isip-waf/nginx-access.log*'),
    ('nginx-error', '/var/log/isip-waf/nginx-error.log*'),
    ('apache-access', '/var/log/httpd/access_log*'),
    ('apache-vhosts', '/var/log/httpd/virtualhost/access_log*'),
    ('fail2ban', '/var/log/fail2ban.log*'),
)
UNITS = ('isip-waf-nginx.service', 'isip-waf-anubis.service',
         'httpd.service', 'fail2ban.service', 'firewalld.service')
LIMIT = 200


# Report file availability without retaining request lines or secret contents.
#
def file_info(path):
    path = Path(path)
    result = {'path': str(path)}
    try:
        info = path.stat()
        result.update(size_bytes=info.st_size, modified_unix=info.st_mtime,
                      symlink=path.is_symlink())
        if not stat.S_ISREG(info.st_mode):
            result['status'] = 'not_regular'
        else:
            # Opening a regular source confirms access under the current account.
            #
            with path.open('rb'):
                pass
            result['status'] = 'readable'
    except FileNotFoundError:
        result['status'] = 'missing'
    except PermissionError:
        result['status'] = 'permission_denied'
    except OSError:
        result['status'] = 'unavailable'
    return result


# Enumerate one known log directory with a bounded number of matching records.
#
def log_inventory(label, pattern):
    path = Path(pattern)
    result = {'source': label, 'pattern': pattern, 'files': [], 'truncated': False}
    try:
        with os.scandir(str(path.parent)) as entries:
            for entry in entries:
                if fnmatch.fnmatchcase(entry.name, path.name):
                    if len(result['files']) == LIMIT:
                        result['truncated'] = True
                        break
                    result['files'].append(file_info(entry.path))
        result['files'].sort(key=lambda item: item['path'])
        result['status'] = 'observed' if result['files'] else 'no_matches'
    except FileNotFoundError:
        result['status'] = 'directory_missing'
    except PermissionError:
        result['status'] = 'permission_denied'
    except OSError:
        result['status'] = 'unavailable'
    return result


# Bound configuration reads and expose only format names and log destinations.
# This lightweight inventory leaves Nginx syntax interpretation to later work.
#
def nginx_inventory(path):
    result = {'path': str(path), 'status': 'unavailable', 'log_formats': [], 'logs': []}
    try:
        with Path(path).open('rb') as stream:
            content = stream.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            result['status'] = 'too_large'
            return result
        text = content.decode('utf-8', errors='replace')
        text = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
        result['log_formats'] = sorted(set(re.findall(r'\blog_format\s+([A-Za-z0-9_]+)', text)))
        for match in re.finditer(r'\b(access_log|error_log)\s+([^;\n]+);', text):
            result['logs'].append({'directive': match.group(1), 'arguments': match.group(2).strip()})
        result['status'] = 'observed'
    except (OSError, ValueError):
        pass
    return result


# Report metric binding settings without displaying signing keys or other env values.
#
def metrics_inventory(path):
    result = {'path': str(path), 'status': 'unavailable', 'settings': {}}
    try:
        with Path(path).open('rb') as stream:
            data = stream.read(65537)
        if len(data) > 65536:
            result['status'] = 'too_large'
            return result
        for line in data.decode('utf-8', errors='replace').splitlines():
            match = re.fullmatch(r'(METRICS_BIND|METRICS_BIND_NETWORK)=(.*)', line.strip())
            if match:
                result['settings'][match.group(1)] = match.group(2)
        result['status'] = 'observed'
        result['note'] = 'Port 0 is dynamically assigned. Endpoint availability requires a later probe.'
    except OSError:
        pass
    return result


# Use bounded read-only subprocesses and avoid exporting raw journal messages.
#
def command_output(arguments):
    try:
        result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, timeout=10,
                                env=dict(os.environ, LC_ALL='C'))
        return result.returncode, result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, ''


# Inspect service identity and the presence of readable journal records.
#
def unit_inventory(unit):
    code, output = command_output(['systemctl', 'show', '--no-pager',
                                  '--property=LoadState,ActiveState,SubState', unit])
    fields = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
    result = {'unit': unit, 'status': 'observed' if code == 0 else 'unavailable',
              'properties': fields}
    code, output = command_output(['journalctl', '--quiet', '--no-pager',
                                  '--unit=' + unit, '--lines=1', '--output=json'])
    result['journal'] = 'unavailable' if code != 0 else 'no_visible_records'
    for line in output.splitlines():
        try:
            event = json.loads(line)
            if isinstance(event, dict):
                result['journal'] = 'visible_records'
                result['latest_visible_realtime_us'] = event.get('__REALTIME_TIMESTAMP')
        except ValueError:
            pass
    return result


# Build one source inventory, retaining absence and access restrictions explicitly.
#
def inventory():
    return {
        'schema': 'isip-waf-research-inventory-v1',
        'generated_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'effective_uid': os.geteuid(),
        'files': [file_info(path) for path in FILES],
        'logs': [log_inventory(label, pattern) for label, pattern in LOGS],
        'nginx': [nginx_inventory('/etc/isip-waf/' + name)
                  for name in ('nginx.conf', 'nginx.next.conf')],
        'metrics': metrics_inventory('/etc/isip-waf/anubis.env'),
        'units': [unit_inventory(unit) for unit in UNITS],
        'limitations': [
            'Inventory describes visible sources; it does not calculate traffic statistics.',
            'Nginx directives are a lexical summary; included configuration files are not expanded.',
            'No visible journal records can reflect permissions or retention, not an absence of traffic.',
            'Rotated-file discovery is limited to 200 matches per source.',
            'Metadata alone does not establish log format, retention coverage or crawler identity.',
        ],
    }


# Print a compact operator-facing view while keeping JSON available to collectors.
#
def display(record):
    print('ISIP WAF RESEARCH — SOURCE INVENTORY')
    print('Generated ' + record['generated_at_utc'])
    print('Effective UID ' + str(record['effective_uid']))
    print('\nCONFIGURATION')
    for item in record['files']:
        print('  {}  {}'.format(item['status'], item['path']))
    print('\nLOG SOURCES')
    for source in record['logs']:
        print('  {}  {}  {} files{}'.format(source['source'], source['status'],
              len(source['files']), ' (truncated)' if source['truncated'] else ''))
        for item in source['files'][:5]:
            print('    {}  {}  {} bytes'.format(item['status'], item['path'], item.get('size_bytes', '?')))
        if len(source['files']) > 5:
            print('    Additional file metadata is available with --json')
    print('\nNGINX LOG DIRECTIVES')
    for item in record['nginx']:
        print('  {}  {}'.format(item['status'], item['path']))
        print('    Formats ' + ', '.join(item['log_formats']))
        for log in item['logs']:
            print('    {} {}'.format(log['directive'], log['arguments']))
    print('\nANUBIS METRIC SETTINGS')
    print('  ' + record['metrics']['status'])
    for key, value in sorted(record['metrics']['settings'].items()):
        print('  {}={}'.format(key, value))
    print('\nSERVICES AND JOURNALS')
    for item in record['units']:
        print('  {}  {}  {}  journal {}'.format(item['unit'], item['status'],
              item['properties'].get('ActiveState', '?'), item['journal']))
    print('\nCOVERAGE NOTES')
    for note in record['limitations']:
        print('  ' + note)


# Keep subcommands explicit while retaining Python 3.6 argparse compatibility.
#
def main():
    parser = argparse.ArgumentParser(description='ISIP WAF traffic research')
    commands = parser.add_subparsers(dest='command')
    inspect = commands.add_parser('inventory', help='Inspect traffic source availability')
    inspect.add_argument('--json', action='store_true', help='Emit structured source metadata')
    args = parser.parse_args()
    if args.command is None:
        parser.print_help()
        return 0
    record = inventory()
    if args.json:
        print(json.dumps(record, indent=2, sort_keys=True))
    else:
        display(record)
    return 0


# Return command errors without producing an internal traceback for ordinary I/O.
#
if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit('[FAIL] ' + str(error))

# end of file
