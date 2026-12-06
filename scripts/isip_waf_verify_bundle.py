#!/usr/bin/env python3
"""Verify an offline WAF bundle against its SHA256SUMS inventory."""
import argparse
import hashlib
import re
from pathlib import Path


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_tree(root):
    if not root.is_dir() or root.is_symlink():
        raise ValueError('Missing or symlinked directory: ' + str(root))
    for path in root.rglob('*'):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError('Symlink or special file in source: ' + str(path))

def verify_hash_inventory(root):
    inventory = root / 'SHA256SUMS'
    if not inventory.is_file() or inventory.is_symlink():
        raise ValueError('Missing candidate SHA256SUMS')
    expected = {}
    for line in inventory.read_text().splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([^\s]+)', line)
        if not match:
            raise ValueError('Invalid candidate inventory line')
        rel = Path(match.group(2))
        if rel.is_absolute() or '..' in rel.parts or str(rel) in expected:
            raise ValueError('Unsafe or duplicate candidate inventory entry')
        expected[str(rel)] = match.group(1)
    if not expected:
        raise ValueError('Inventory has no entries')
    actual = {
        path.relative_to(root).as_posix(): sha256(path)
        for path in root.rglob('*')
        if path.is_file() and path != inventory
    }
    if actual != expected:
        raise ValueError('Candidate inventory mismatch')
    return sha256(inventory)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    root = args.bundle.absolute()
    try:
        if any(path.is_symlink() for path in root.parents):
            raise ValueError("Symlinked bundle ancestor")
        require_tree(root)
        print(f"Bundle verified. Inventory SHA-256: {verify_hash_inventory(root)}")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Verification failed: {error}\n")


if __name__ == "__main__":
    main()
