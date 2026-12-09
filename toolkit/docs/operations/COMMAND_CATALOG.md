# wafctl command and source catalog

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


[Return to the operations index](../AAREADME.operations.md)

## 1. Invocation and privilege

Use `bash scripts/isip_wafctl.sh COMMAND ...` from `/opt/isip-waf`.
Add sudo when the command requires protected system state or live mutation.
Private tests/draft operations often require the ordinary project user instead.
The literal `<value>` syntax below means supply a real argument; do not paste
angle-bracket placeholders into a shell. Each command is independent, not an
ordered deployment script. Read built-in help and helper preconditions.

The dispatcher uses `set -u`, early help handling, SCRIPT_DIR and independent
routes for some subsystems. Legacy standalone copies in `scripts/archive/`
are retained history, not automatically current entrypoints.

## 2. Current operations most likely to be needed

| Command after wafctl prefix | Purpose | Effect |
| --- | --- | --- |
| `help` / `--help` | Display current dispatcher help | Read-only |
| `status production` | Broader production service/listener inspection | Inspection; can fail on missing legacy dependencies |
| `policy-show` | Installed policy and fingerprint | Protected inspection, not proof of runtime equality |
| `policy-verify` | Installed Anubis inputs/receipt verification | Protected inspection; does not prove all route behavior |
| `policy-update <file>` | Private replacement initialization/preview | Private process test, no policy installation |
| `policy-update <file> --apply` | Policy/receipt replacement and Anubis transition | Live mutation; ensure dependent Nginx restoration |
| `policy-recover` | Recover pending interrupted policy update | Live recovery as needed |
| `classroom status` | Read classroom receipt and current config hashes | Protected inspection; helper can initialize its state/lock |
| `classroom apply <candidate>` | Exact classroom config transaction | Live Nginx config/reload plus probes |
| `classroom rollback` | Restore recorded pre-classroom config | Live config/reload/recovery |
| `rollback apache-only production` | Reverse listener cutover from original recovery record | Disruptive Apache-only recovery |
| `research inventory` | Enumerate configured traffic evidence sources | Inventory, not analysis; installation/version dependent |
| `research inventory --json` | Structured source inventory | Same scope, private output recommended |

The classroom dispatcher forwards remaining arguments to
`isip_waf_classroom_live.py`; argparse enforces status/apply/rollback arity.
The installer adds a single help row and early dispatch branch and backs up
the prior shell file. It does not replace the entire existing dispatcher.

## 3. Draft/release/cutover commands

These are confirmed command names from the older complete reference and
provided dispatcher. Exact dependencies and artifacts must be inspected on
the current checkout before invoking older routes.

| Family | Commands / purpose |
| --- | --- |
| Discovery | `list`, `inspect <env>` |
| Drafts | `clone <source> <name>`, `diff <source> <name>`, `validate <name>`, `plan <name>` |
| Promotion planning | `plan-promotion <cand> <dest>`, `production-gate` |
| Snapshot | `snapshot <env>` creates a manifest-only snapshot, not full recovery files |
| Legacy release | `release-inventory <candidate>`, `release <candidate> <id> <evidence>`, `verify-release <id>` |
| Candidate update/review | `update <source> <new>`, `promote <cand> <id> <evidence>`, `verify-review <id>` |
| Legacy production assessment | `promote <id> production`; not interchangeable with real cutover |
| Socket candidates | `stage-socket <source> <new>`, `verify-socket <candidate>` |
| Bundle generation | `build-cutover <candidate> <id>` |
| Dedicated service/config installation | `install-cutover <id> [--apply]`; does not itself switch traffic |
| Installation verification | `verify-cutover-install <id>` |
| Host migration preparation | `prepare-host-migration <bundle> <id> <ip>` |
| Migration staging | `stage-host-migration <id> [--apply]`, `verify-host-migration <id>` |
| Live activation | `activate cutover-* production`, through guarded adapter |
| Non-cutover activation | `activate <id> production` can select legacy assessment behavior |

The real deployed identifiers were `cutover-0008`, `host-migration-0008`, and
approved change `ISIP-WAF-20261116`. Do not create a new deployment by modifying
those historical approval bytes. A direct helper check exists:

```text
sudo python3 scripts/isip_waf_live_adapter.py check cutover-0008
```

It validates pinned inputs and may reject current overlays as drift. It is not
the same as classroom status, an application compatibility check, or calendar
approval. A previously passing check does not authorize a different scope.

## 4. Private staging and experimental lifecycle

The older reference documents `stage-nginx`, `stage-anubis`,
`preflight experiment-01`, `provision <env>`, `start <env>`, `stop <env>`,
`recover <env>`, `recover-crash experiment-01`,
`test frontend-candidate-0006`, and
`rehearse-lifecycle frontend-candidate-0006`.

These rely on old environment IDs, generated drafts and helper files. In
particular, `recover experiment-01` historically expected
`scripts/isip_waf_recover.sh`, which an earlier cleanup listing had removed.
Do not assume the dispatcher name proves its dependency still exists.
`recover-crash` is a separate embedded route.

The old 15-host Nginx/Apache integration test targets archived draft-0002
packages and fixed loopback ports. It is not the classroom test and should
not be run without checking its exact artifact prerequisites and listener
availability. No need exists to rerun it merely because a new documentation
package was installed.

## 5. Checkpoint and recovery families

| Command | Scope |
| --- | --- |
| `checkpoint production` | Protected Apache-only checkpoint capture |
| `verify-checkpoint <id>` | Verify checkpoint hashes |
| `rehearse-checkpoint <id>` | Scratch reconstruction |
| `rollback-targets production` | Inspect registered targets |
| `recovery-prepare production` | Verify baseline and retain evidence |
| `rollback-rehearsal apache-only` | Private recovered Apache rehearsal |
| `rollback-preflight <id> production` | Recovery assessment, no live restore |
| `rollback <checkpoint-id> production` | Legacy checkpoint preflight route |
| `rollback previous production` | Historical target assessment, can remain blocked |
| `rollback apache-only production` | Real adapter recovery |
| `transaction-selftest` | Scratch journal fixture |
| `cutover-transaction-selftest` | Cutover transaction fixtures |

Similar command names have materially different effects. A checkpoint manifest
is not the complete current service/overlay/authentication backup. Use the
runbook and exact implementation before a mutating recovery action.

## 6. Research subsystem — do not overstate it

The inspected Research configuration package provides literal JSON source
settings, source inventory and a normalized-event schema. Documented subcommands
include `research --help`, `research config`, `research schema`, and inventory.
The default inventory sources include Nginx access/error, Apache active/rotated
logs, Fail2Ban logs, relevant config paths and systemd units.

Design defaults included America/New_York reporting, 365-day retention and
`/var/lib/isip-waf/research` storage. Those settings are contracts for later
collector work; the inspected configuration patch did **not** create a data
store, implement retention deletion, parse traffic, classify AI, or generate
statistics. Current installation should be confirmed before relying on them.

The schema distinguishes observed time, event time and provenance. Missing
hostname/request ID should remain unknown, not be invented. Source configuration
is not shell code and should never be sourced as an environment script.

## 7. Principal source files

| File / group | Responsibility |
| --- | --- |
| `scripts/isip_wafctl.sh` | Dispatcher/help and early subsystem delegation |
| `scripts/isip_wafctl_utilities.sh`, `lib/isip_waf_config.sh` | Existing shell utilities/config support; inspect exact checkout |
| `scripts/isip_waf_live_adapter.py` | Real approved cutover and Apache-only restoration |
| `scripts/isip_waf_cutover_transaction.py` | Cutover transaction routing/fixtures |
| `scripts/isip_waf_prepare_active_anubis.py` | Installed runtime preparation/verification |
| `scripts/isip_waf_policy_update.py` | Policy preview/apply/recovery |
| `scripts/isip_waf_nginx_limits.py` | Original shared all-host limits and initial injection |
| `scripts/isip_waf_build_cutover_bundle.py` | Bundle generation; not yet reconciled with classroom overlay |
| `scripts/isip_waf_classroom.py` | Scoped classroom renderer and prepare-only candidate builder |
| `scripts/isip_waf_classroom_live.py` | Classroom hash checks, journal, apply/status/rollback and smoke probes |
| `scripts/isip_waf_classroom_install_cli.py` | One-time project dispatcher integration |
| `tests/isip_waf_classroom_test.py` | Real-Nginx synthetic private concurrency fixture |
| `tests/isip_waf_classroom_transaction_test.py` | Mocked transaction/dispatcher failure fixtures |
| Neutral release's `scripts/isip_waf_install_neutral_anubis.py` | Custom executable/override installation and recovery |
| Neutral release content/recovery tests | Native content behavior and scratch failure recovery |
| `research/cli.py`, `research/settings.py` | Separate inventory/configuration subsystem |

This is a responsibility map, not an exhaustive freshly enumerated checkout.
Archived `.before-*`, `.bak`, editor backup and bytecode files must not be
mistaken for current maintained entrypoints.
