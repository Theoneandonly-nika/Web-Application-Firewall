# WAFctl command reference

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


Run commands from `~/isip_waf` with `bash scripts/isip_wafctl.sh` followed by a
command from the tables below. Use `sudo bash scripts/isip_wafctl.sh` for
privileged operations. Angle brackets mark values you supply. Square brackets
mark optional arguments. This reference follows the two-file WAFctl dispatcher,
including commands omitted from its built-in help.

## Inspect and prepare configurations

| Command | Purpose |
|---|---|
| `help` or `--help` | Show help. Running WAFctl with no arguments also shows help. |
| `list` | List configured environments. |
| `inspect <env>` | Display an environment's configuration. |
| `status <env>` | Inspect service and listener status. `https-stage` has its own status handler. |
| `clone <source> <name>` | Clone a configured environment into a draft candidate. |
| `diff <source> <name>` | Compare an environment with a draft candidate. |
| `validate <name>` | Validate a draft candidate manifest. |
| `plan <name>` | Preview provisioning requirements for a candidate. |
| `snapshot <env>` | Save a manifest-only snapshot. Use `checkpoint` for protected recovery files. |
| `plan-promotion <candidate> production` | Inspect blockers for promoting a candidate to production. |

## Private staging and tests

| Command | Purpose |
|---|---|
| `stage-nginx <candidate> <http-port> <https-port> <anubis-port> [source-copy]` | Stage a private Nginx configuration. |
| `stage-anubis <candidate> <anubis-port> <metrics-port> <verified-source-env-copy>` | Stage private Anubis environment settings. |
| `preflight experiment-01` | Check staged Nginx and Anubis inputs. |
| `provision <env>` | Validate provisioning for `experiment-01` or `https-stage`. |
| `start experiment-01` | Start the private experiment. |
| `start https-stage [compatibility&#124;staging] [https-stage-NNNN]` | Start private HTTPS staging with optional policy and candidate selection. |
| `stop <env>` | Stop `experiment-01` or `https-stage`. |
| `recover experiment-01` | Dispatch to the standalone recovery script. This route needs `scripts/isip_waf_recover.sh` at its original path. |
| `recover-crash experiment-01` | Run the embedded recovery function for the isolated experiment. |
| `stage-socket <source> <new>` | Create a dynamic-user and Unix-socket draft. |
| `verify-socket <candidate>` | Verify that draft's checksums and host scope. |
| `test frontend-candidate-0006` | Run the supported isolated candidate test suite and save evidence. |
| `rehearse-lifecycle frontend-candidate-0006` | Rehearse activation and recovery in isolation. |

## Release and review artifacts

| Command | Purpose |
|---|---|
| `release-inventory <candidate>` | Inspect the candidate inputs needed for a release. |
| `release <candidate> <release-id> <evidence>` | Build a checksummed release snapshot for review. |
| `verify-release <release-id>` | Verify a release snapshot's integrity. |
| `update <source-candidate> <new-candidate>` | Copy a frontend candidate into a new draft revision. |
| `promote <frontend-candidate> <release-id> <test-result.json>` | Build a review release from test evidence. |
| `verify-review <release-id>` | Verify the review release's manifest and hashes. |
| `promote <release-id> production` | Run the legacy production promotion assessment. |
| `production-gate` | Inspect the production readiness registry as root. |

## Cutover preparation and activation

| Command | Purpose |
|---|---|
| `build-cutover <candidate> <cutover-id>` | Generate a versioned Nginx and Anubis service bundle. |
| `install-cutover <bundle-id> [--apply]` | Preview installation or, with `--apply`, write the dedicated service files without starting the services. |
| `verify-cutover-install <bundle-id>` | Check installed bundle files against their receipt. |
| `prepare-host-migration <cutover-id> <migration-id> <public-ip>` | Generate checksum-pinned Apache loopback and public Nginx listener replacements. |
| `stage-host-migration <migration-id> [--apply]` | Preview staging or, with `--apply`, write host migration inputs under `/etc/isip-waf`. |
| `verify-host-migration <migration-id>` | Verify staged inputs and Apache original hashes. |
| `activate <release-id> production` | For legacy release IDs, run the read-only activation assessment. The `cutover-*` form below takes precedence. |
| `activate <cutover-id> production` | **Switch live listeners.** Requires a `cutover-*` ID, root, and an approved installed plan. |

## Checkpoints and recovery

| Command | Purpose |
|---|---|
| `checkpoint production` | Capture a protected Apache-only checkpoint. |
| `verify-checkpoint <checkpoint-id>` | Verify checkpoint integrity. |
| `rehearse-checkpoint <checkpoint-id>` | Reconstruct verified files in private scratch storage. |
| `rollback-targets production` | Inspect registered recovery targets as root. |
| `recovery-prepare production` | Check the live Apache baseline and record recovery evidence. |
| `rollback-rehearsal apache-only` | Boot checkpoint-derived Apache on private listeners. |
| `rollback-preflight <checkpoint-id> production` | Check a protected checkpoint for recovery planning. |
| `rollback <checkpoint-id> production` | Route a checkpoint ID to the read-only rollback preflight. |
| `rollback previous production` | Inspect the registered previous target. This route ends with a blocked status. |
| `rollback apache-only production` | **Restore live Apache-only service** using the recorded cutover transaction. Requires root. |
| `transaction-selftest` | Test the journal with disposable state. |
| `cutover-transaction-selftest` | Exercise the cutover transaction and recovery fixtures. |

The approved-plan check for the live cutover is a direct helper invocation:

```bash
sudo python3 scripts/isip_waf_live_adapter.py check cutover-0008
```

See [the operations runbook](OPERATIONS.md) for when to run activation and
rollback, and how to verify the public result.
