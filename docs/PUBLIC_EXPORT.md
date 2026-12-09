# Public source export review

This expansion publishes canonical WAF code supplied by the author alongside
the repository's existing generic offline tools. It is a source reference, not
an import of a production filesystem or private repository history.

## Scope and provenance

The imported snapshot contains 129 canonical text files before the additional
public guide, catalog, checker and manifest: 29 scripts, 67 tests/rehearsals, one
shared library, two research helpers/tests, 12 configuration/policy examples and
18 operations/reference documents. It represents over 44,000 lines of source and
documentation, not 44,000 lines of core runtime logic.

The files retain their original module names, relative layout, purpose comments
and revision notes. Duplicate before/backup/editor copies were not imported.
The generic top-level `scripts/` and local demo remain separate, supported public
entry points; original-source exports live under `toolkit/`.

## Normalization

Deployment-specific domains and addresses were replaced with reserved examples.
Personal home paths, email identifiers and machine identifiers were normalized.
Generic application/service paths such as `/etc/isip-waf` and standard Apache
paths remain where they explain the original implementation.

Two pinned deployment digest values were replaced with illustrative digests.
They must not be interpreted as valid checksums/approvals for a running system.
The new manifest describes the public transformed source only.

Each code file identifies the public reference export. Historical documents
explicitly say their recorded deployment checks do not validate this snapshot.
Any historical paths or references to absent staging/release artifacts are
context for the design, not a complete working public deployment recipe.

## Exclusions

The export omits private `.git` history, live environment/candidate data, signing
keys and TLS material, raw logs, protected release/checkpoint state, migration
receipts, snapshots, compiled caches and editor/backup files. It does not include
private publication/redaction maps, which would undo identifier normalization.

## Verification performed

- Canonical Python source parses and all included shell source passes Bash syntax
  checking in the validation environment.
- The original CLI help renders without invoking service operations.
- The selected classroom transaction, policy transaction, frontend restoration,
  cutover restoration and research-inventory fixtures pass in disposable storage
  with mocked host operations. Some fixtures use local substitute HTTP services.
- Public content was scanned for supplied production identifiers, nonreserved
  addresses, private-key blocks, token patterns and long opaque key/payload-like
  literals. Automated scans are safeguards, not a guarantee that all sensitivity
  or operational assumptions have been removed.
- The public manifest verifies transformed source bytes, not a deployment or
  cryptographic publisher identity.

The full set of runtime/integration tests was not executed. Several tests need
specific binaries, namespaces, Unix identities, complete private candidates,
TLS fixtures, ports, service managers or privileged isolation. Do not run them
against a live host without reviewing their setup and effects.

## Deployment and maintenance

The archive is historical source context. Installed operations must follow the
maintained private deployment/runbook and be verified against actual current
configuration. Public policy examples are not authority to bypass authentication.
None of the imported material updates a running WAF, enables services, changes
firewall policy or grants access merely by being published.

The later TCP/SSH monitoring component is maintained in
[Collector](https://github.com/Theoneandonly-nika/Collector). Its public adapter
example illustrates CLI dispatch without replacing a site's full WAF entry point.
