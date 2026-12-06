#!/usr/bin/env python3
"""Render review-only configs using the original ISIP WAF route renderer."""
import argparse
import re
import sys

HOST_PATTERN = re.compile(r'(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
SOCKET_PATTERN = re.compile(r'/[A-Za-z0-9_./-]+\Z')


def require(test, message):
    # Fail closed whenever expected data is absent or malformed.
    #
    if not test:
        raise ValueError(message)


def validate_hostname(name):
    # Prevent nginx directives, hostname wildcards, and placeholders.
    #
    require(isinstance(name, str) and HOST_PATTERN.fullmatch(name) is not None,
            'Unsafe hostname: {}'.format(name))
    require(name != 'bogus-domain.invalid' and not name.endswith('.invalid'),
            'Invalid/placeholder hostname: ' + name)


def validate_port(value):
    # Restrict staging listeners to non-privileged, non-production ports.
    #
    require(1024 <= value <= 65535 and value not in (80, 443), 'Unsafe staging port')
    return value


def validate_backend(value):
    # Require an explicitly selected IPv4 loopback HTTP target.
    #
    require(re.fullmatch(r'127\.0\.0\.1:[0-9]{1,5}', value) is not None,
            'Backend must be explicit 127.0.0.1:PORT')
    port = int(value.rsplit(':', 1)[1])
    validate_port(port)
    return value


def validate_socket(value):
    # A relative or dynamic path could produce unsafe generated directives.
    #
    require(SOCKET_PATTERN.fullmatch(value) is not None and '..' not in value.split('/'),
            'Unsafe Anubis socket path')
    require(len(value.encode('utf-8')) < 100, 'Unix socket path is too long')
    return value


def make_nginx(names, port, socket):
    # Generate a standalone nginx configuration limited to IPv4 loopback.
    # The matched name is forwarded unchanged; client-controlled XFF is reset.
    #
    lines = [
        '# WAFctl staging candidate only; not production-ready.',
        'worker_processes 1;',
        'pid /tmp/isip-waf-stage-nginx.pid;',
        'error_log stderr notice;',
        'events { worker_connections 128; }',
        'http {',
        '  access_log off;',
        '  server {',
        '    listen 127.0.0.1:{};'.format(port),
        '    server_name _;',
        '    return 421;',
        '  }',
        '  server {',
        '    listen 127.0.0.1:{};'.format(port),
        '    server_name {};'.format(' '.join(names)),
        '    location / {',
        '      proxy_http_version 1.1;',
        '      proxy_set_header Host $host;',
        '      proxy_set_header X-Real-IP $remote_addr;',
        '      proxy_set_header X-Forwarded-For $remote_addr;',
        '      proxy_set_header X-Forwarded-Proto $scheme;',
        '      proxy_set_header Forwarded "";',
        '      proxy_pass http://unix:{}:;'.format(socket),
        '    }',
        '  }',
        '}',
        '',
    ]
    return '\n'.join(lines)


def make_env(socket, backend):
    # Express the known Anubis 1.28.2 parameters without deploying a unit.
    # The policy must be configured and tested separately before any start.
    #
    return '\n'.join([
        '# Review-only example; do not load into production systemd.',
        'BIND_NETWORK=unix',
        'BIND={}'.format(socket),
        'TARGET=http://{}'.format(backend),
        'POLICY_FNAME=REPLACE_WITH_APPROVED_POLICY_PATH',
        '',
    ])

def main():
    parser = argparse.ArgumentParser(description="Render an offline WAF route draft")
    parser.add_argument("format", choices=("nginx", "anubis-env"))
    parser.add_argument("--host", action="append")
    parser.add_argument("--port", type=int, default=18081)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--backend")
    args = parser.parse_args()
    try:
        socket = validate_socket(args.socket)
        if args.format == "nginx":
            hosts = args.host or []
            require(1 <= len(hosts) <= 64 and len(set(hosts)) == len(hosts),
                    "Provide between 1 and 64 distinct --host values")
            for host in hosts:
                validate_hostname(host)
            validate_port(args.port)
            sys.stdout.write(make_nginx(hosts, args.port, socket))
        else:
            require(args.backend, "Provide an explicit --backend on IPv4 loopback")
            sys.stdout.write(make_env(socket, validate_backend(args.backend)))
    except ValueError as error:
        parser.exit(1, f"Cannot render route draft: {error}\n")


if __name__ == "__main__":
    main()
