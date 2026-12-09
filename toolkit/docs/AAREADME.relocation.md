# Toolkit relocation

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


Recorded UTC: 2026-11-26T03:22:43.694663+00:00

The maintained repository is now /opt/isip-waf.
The previous home copy was moved to a protected toolkit-relocation
backup under /var/lib/isip-waf.

Ownership, group, permissions and ACLs were preserved.
No production service was restarted.

Operator entrypoint:
    sudo isip-wafctl classroom status

The wrapper is /usr/local/sbin/isip-wafctl, with a compatibility
link at /usr/sbin/isip-wafctl for the observed sudo search path.

Configuration, runtime files, logs and recovery records remain
in their existing system locations.

Historical command references and recorded old backup paths
retain their original locations for provenance.
Current operations documentation uses /opt/isip-waf.
The documentation checksum inventory was refreshed after this edit.
