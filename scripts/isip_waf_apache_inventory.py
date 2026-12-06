#!/usr/bin/env python3
"""Summarize virtual hosts in one explicitly supplied Apache config file."""
import argparse
import json
from pathlib import Path
import re
import shlex
import sys

VHOST_OPEN = re.compile(r"^\s*<VirtualHost\s+([^>]+)>\s*$", re.IGNORECASE)
VHOST_CLOSE = re.compile(r"^\s*</VirtualHost>\s*$", re.IGNORECASE)
REVIEW = frozenset({
    "redirect", "redirectmatch", "proxypass", "proxypassreverse",
    "rewriterule", "rewritecond", "alias", "scriptalias", "serverpath",
    "include", "includeoptional",
})
TLS = frozenset({"sslcertificatefile", "sslcertificatechainfile", "sslcertificatekeyfile"})


def inventory(text):
    hosts = []
    current = None
    warnings = []
    for number, line in enumerate(text.splitlines(), 1):
        opening = VHOST_OPEN.fullmatch(line)
        if opening:
            if current is not None:
                raise ValueError(f"Nested virtual host at line {number}")
            current = {"line": number, "listeners": opening[1].split(),
                       "server_name": None, "server_aliases": [],
                       "review_directives": [], "tls_configured": False}
            continue
        if VHOST_CLOSE.fullmatch(line):
            if current is None:
                raise ValueError(f"Unexpected virtual host close at line {number}")
            hosts.append(current)
            current = None
            continue
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError as error:
            raise ValueError(f"Malformed directive at line {number}") from error
        if not tokens:
            continue
        name, *args = tokens
        name = name.lower()
        if name in {"include", "includeoptional"}:
            warnings.append(f"Include at line {number} was not expanded")
        if current is None:
            continue
        if name == "servername" and args:
            current["server_name"] = args[0]
        elif name == "serveralias":
            current["server_aliases"].extend(args)
        elif name in TLS:
            current["tls_configured"] = True
        elif name in REVIEW:
            current["review_directives"].append({"line": number, "name": name})
    if current is not None:
        raise ValueError(f"Unclosed virtual host from line {current['line']}")
    return {"virtual_hosts": hosts, "warnings": warnings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        if args.config.is_symlink() or not args.config.is_file():
            raise ValueError("Provide an unlinked regular config file")
        report = inventory(args.config.read_text(encoding="utf-8"))
        json.dump(report, sys.stdout, indent=2)
        print()
    except (OSError, ValueError) as error:
        parser.exit(1, f"Cannot inventory config: {error}\n")


if __name__ == "__main__":
    main()
