#!/usr/bin/env python3
"""Exercise the public WAF workflow using an isolated synthetic bundle."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def run(script, *args, expect=0):
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), *map(str, args)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != expect:
        raise RuntimeError(f"{script}: expected {expect}, got {result.returncode}\n{result.stderr}")
    return result.stdout


def main():
    inventory = json.loads(run("isip_waf_apache_inventory.py", ROOT / "examples/apache-vhosts.conf"))
    host = inventory["virtual_hosts"][0]["server_name"]
    with tempfile.TemporaryDirectory(prefix="isip-waf-smoke-") as tmp:
        scratch = Path(tmp)
        draft = scratch / "draft"
        run("isip_waf_offline.py", "build", draft, "--host", host)
        run("isip_waf_offline.py", "verify", draft)
        run("isip_waf_offline.py", "build", draft, expect=1)
        run("isip_waf_rehearse_restore.py", draft, "--scratch", scratch)
        config = draft / "nginx.conf"
        config.write_text(config.read_text(encoding="utf-8") + "# synthetic change\n", encoding="utf-8")
        run("isip_waf_offline.py", "verify", draft, expect=1)
        run("isip_waf_rehearse_restore.py", draft, "--scratch", scratch, expect=1)
    run("isip_waf_offline.py", "selftest")
    print("PASS: inventory, build, verification, scratch recovery, tamper rejection, transaction journal")


if __name__ == "__main__":
    main()
