# Full WAF toolkit reference

This directory publishes a substantially larger part of the author's original
WAF work: 29 administration scripts, 67 test/rehearsal sources, the shared shell
configuration library, two research-inventory sources, 12 policy/config examples,
and 18 operations/reference documents from the supplied canonical snapshot.

It is a **sanitized source reference**, not the running server, a production
backup, an installable release, or a claim that every included test can run from
this public checkout. The original source snapshot predates the later connection
monitoring integration. See [Collector](https://github.com/Theoneandonly-nika/Collector)
for the separately maintained TCP/SSH collectors and CLI adapter example.

## Two useful entry points

For runnable public examples, start with the repository's [offline workflow](../README.md)
and [local proxy demo](../examples/local-demo/). Those remain independent of this
reference tree.

To inspect the original administration command surface without deployment:

```sh
bash toolkit/scripts/isip_wafctl.sh help
```

To run the reviewed public reference checks without sudo:

```sh
python3 toolkit/REFERENCE_CHECKS.py
```

These checks verify the export inventory, parse the Python sources, check Bash
syntax, and run five selected disposable test programs. They do not start live
web/firewall services, apply policy, change production configuration, or run the
full set of privileged/runtime rehearsals.

## What is included

| Area | Source to explore |
| --- | --- |
| CLI administration and configuration loading | [dispatcher](scripts/isip_wafctl.sh), [utilities](scripts/isip_wafctl_utilities.sh), [configuration library](lib/isip_waf_config.sh) |
| Policy updates and recovery | [policy transaction](scripts/isip_waf_policy_update.py), [installed-input verifier](scripts/isip_waf_prepare_active_anubis.py) |
| Shared-IP browsing/download controls | [classroom renderer](scripts/isip_waf_classroom.py), [guarded live operations](scripts/isip_waf_classroom_live.py) |
| Durable activation and rollback | [transaction journal](scripts/isip_waf_transaction_journal.py), [cutover transaction](scripts/isip_waf_cutover_transaction.py), [live adapter](scripts/isip_waf_live_adapter.py) |
| Backup and restoration | [checkpoint](scripts/isip_waf_checkpoint.py), [staged restoration](scripts/isip_waf_restore_stage.py), [recovery preparation](scripts/isip_waf_recovery_prepare.py) |
| Frontend, backend and Unix sockets | [frontend preparation](scripts/isip_waf_prepare_frontend.py), [backend preparation](scripts/isip_waf_prepare_backend.py), [socket staging](scripts/isip_waf_socket_stage.py) |
| Host migration and installation stages | [migration preparation](scripts/isip_waf_prepare_host_migration.py), [migration installation](scripts/isip_waf_install_host_migration.py), [cutover installation](scripts/isip_waf_install_cutover.py) |
| Metadata-only research inventory | [research CLI](research/cli.py), [inventory tests](research/tests/test_inventory.py) |
| Access-policy examples | [policy reference notes](config/anubis/README.policy-history.md), [environment templates](config/examples/) |
| Operations and handover | [architecture/security](docs/operations/ARCHITECTURE_AND_SECURITY.md), [runbook](docs/operations/RUNBOOK.md), [change management](docs/operations/CHANGE_MANAGEMENT_AND_HANDOVER.md) |

Browse the complete [source catalog](CATALOG.md) and [export review](../docs/PUBLIC_EXPORT.md)
for provenance, validation boundaries and deliberately excluded material.

## Changes made for publication

- Deployment hostnames, addresses, personal paths and email identifiers were
  replaced consistently with reserved examples.
- Two deployment-pinned digest values were replaced with illustrative digests.
  Those pins are deliberately not valid approvals for a real host or release.
- Code files carry a reference-export comment. Historical documents carry a
  warning that their recorded verification does not validate this export.
- A new [public manifest](PUBLIC_MANIFEST.json) hashes the transformed files.
  It establishes consistency, not publisher authenticity or deployment approval.

The source algorithms and original module layout are retained. These lexical
changes can affect environment-specific assumptions. A checksum of a sanitized
file is not the checksum of its deployed counterpart.

## Deliberately excluded

No private Git history, keys/certificates, live environment files, raw logs,
compiled caches, editor backups, candidate state, release/snapshot material,
checkpoint contents, migration receipts or runtime evidence bundles are included.
Some historical docs/tests therefore refer to absent private fixtures/artifacts.
That is intentional and is not a reason to fabricate passing evidence.

## Operational boundary

Many original commands can operate privileged services or system paths when used
in their intended environment. Do not run arbitrary scripts here with sudo merely
because they are under `tests/`, and do not point them at a live host to make a
missing-fixture test pass. Public `.example` domains/IPs are review placeholders.

Reuse requires reviewing dependencies, identity/trust boundaries, host-specific
paths, complete recovery inputs and the actual runtime configuration. Preserve
Apache authentication boundaries when adapting public Anubis access rules.
