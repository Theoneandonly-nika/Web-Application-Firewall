#!/usr/bin/env python3
"""Build and verify review-only WAF configuration bundles."""
import argparse
from pathlib import Path
import sys

import isip_waf_nginx_limits as limits
import isip_waf_render_routes as routes
import isip_waf_transaction_journal as journal
import isip_waf_verify_bundle as bundle


def build(args):
    hosts = args.host or ["demo.example"]
    routes.require(1 <= len(hosts) <= 64 and len(set(hosts)) == len(hosts),
                   "Provide between 1 and 64 distinct hosts")
    for host in hosts:
        routes.validate_hostname(host)
    port = routes.validate_port(args.port)
    socket = routes.validate_socket(args.socket)
    backend = routes.validate_backend(args.backend)
    routes.require(backend != f"127.0.0.1:{port}", "Frontend and backend ports must differ")

    nginx = limits.inject(routes.make_nginx(hosts, port, socket), socket, 1)
    env = routes.make_env(socket, backend)
    output = args.output.absolute()
    if any(parent.is_symlink() for parent in output.parents):
        raise ValueError("Symlinked output ancestor")
    output.mkdir(mode=0o700)
    files = {"anubis.env.example": env, "nginx.conf": nginx}
    for name, content in files.items():
        with (output / name).open("x", encoding="utf-8") as stream:
            stream.write(content)
    manifest = "".join(f"{bundle.sha256(output / name)}  {name}\n" for name in sorted(files))
    with (output / "SHA256SUMS").open("x", encoding="utf-8") as stream:
        stream.write(manifest)
    print(f"Review bundle written to {output}")


def verify(path):
    root = path.absolute()
    if any(parent.is_symlink() for parent in root.parents):
        raise ValueError("Symlinked bundle ancestor")
    bundle.require_tree(root)
    print(f"Bundle verified. Inventory SHA-256: {bundle.verify_hash_inventory(root)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    draft = commands.add_parser("build", help="Write a new review directory")
    draft.add_argument("output", type=Path)
    draft.add_argument("--host", action="append")
    draft.add_argument("--port", type=int, default=18081)
    draft.add_argument("--socket", default="/tmp/isip-waf-example.sock")
    draft.add_argument("--backend", default="127.0.0.1:18082")
    check = commands.add_parser("verify", help="Check an existing review directory")
    check.add_argument("bundle", type=Path)
    commands.add_parser("selftest", help="Run the isolated transaction journal self-test")
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args)
        elif args.command == "verify":
            verify(args.bundle)
        else:
            journal.selftest()
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    sys.exit(main())
