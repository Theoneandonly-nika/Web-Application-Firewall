#!/usr/bin/env python3
"""Verify and reconstruct a WAF review bundle in a fresh scratch directory."""
import argparse
from pathlib import Path
import shutil
import tempfile

from isip_waf_offline import verify


def rehearse(source, scratch):
    scratch = scratch.absolute()
    if any(part.is_symlink() for part in (scratch, *scratch.parents)):
        raise ValueError("Scratch directory and its ancestors must be unlinked")
    if not scratch.is_dir():
        raise ValueError("Provide an existing scratch directory")
    source = source.absolute()
    if scratch == source or source in scratch.parents:
        raise ValueError("Scratch must be outside the source bundle")
    verify(source)
    with tempfile.TemporaryDirectory(prefix="isip-waf-restore-", dir=scratch) as work:
        restored = Path(work) / "restored"
        shutil.copytree(source, restored, symlinks=True)
        verify(restored)
    print("Scratch reconstruction verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    try:
        rehearse(args.bundle, args.scratch)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Rehearsal failed: {error}\n")


if __name__ == "__main__":
    main()
