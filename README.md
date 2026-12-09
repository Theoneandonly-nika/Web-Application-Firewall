![Web Application Firewall](assets/banner.svg)

![Stack: Nginx + Anubis + Apache](https://img.shields.io/badge/Stack-Nginx%20%2B%20Anubis%20%2B%20Apache-7366bb?style=flat-square) ![Tools: Python](https://img.shields.io/badge/Tools-Python-3776AB?style=flat-square&logo=python&logoColor=white) ![Demo: Docker Compose](https://img.shields.io/badge/Demo-Docker%20Compose-2496ED?style=flat-square&logo=docker&logoColor=white)

**[Full toolkit](toolkit/README.md)** · **[Quick start](#quick-start-build-and-verify-a-draft)** · **[Architecture](docs/design.md)** · **[Local demo](#try-the-local-demo)** · **[Offline tests](#architecture-and-verification)**

---

## Live production deployment

I designed and deployed this web application firewall at ISIP. It has been live since November 2026 and currently protects **four research websites**. I maintain the deployment and built `isip-wafctl` to manage configuration and policy changes, verify releases, and roll back changes when needed.

After cutover, I verified public HTTPS routing and browser challenges. I also updated the production policy to restore scripted access to public research resources and verified the changes with public probes.

The production architecture uses Nginx at the public edge, Anubis over a Unix socket for request evaluation, and Apache behind the proxy over loopback TLS.

| Layer | Responsibility |
| --- | --- |
| **Nginx** | Public frontend, request rate and concurrency controls |
| **Anubis** | Request evaluation through a Unix socket |
| **Apache** | Backend application service over loopback TLS |
| **isip-wafctl** | Production administration, verification and recovery |

> This repository contains reusable offline review tools and a local demo. The complete production administration toolkit is not a drop-in public deployment package.

## Original toolkit source

The [full toolkit reference](toolkit/README.md) adds **29 administration scripts, 67 test/rehearsal sources, the shared configuration library, research inventory helpers, policy examples and operations documentation** from my original WAF work.

It includes the `isip-wafctl` dispatcher and utilities, guarded policy transactions, classroom limits, durable cutover/rollback logic, checkpoints, Unix-socket staging, host migration and recovery helpers.

The export contains over 44,000 lines of source and documentation. Deployment identifiers and pinned digests have been normalized. It is a **sanitized reference snapshot**, not a production installation bundle. See the [source catalog](toolkit/CATALOG.md) and [publication review](docs/PUBLIC_EXPORT.md).

Run the reviewed source checks without sudo:

```sh
python3 toolkit/REFERENCE_CHECKS.py
```

The original runtime rehearsals have additional prerequisites and are not run automatically. The generic offline workflow and local demo below remain the runnable public entry points.

## Architecture and verification

Read the [design and recovery walkthrough](docs/design.md) for the production architecture, the decisions behind the toolkit, and where each public component fits.

Run the full offline smoke test on Linux:

```sh
python3 tests/smoke.py
```

You can also rehearse recovery of a verified draft in scratch storage:

```sh
python3 scripts/isip_waf_rehearse_restore.py ./waf-review --scratch /tmp
```

## Quick start: build and verify a draft

From a fresh checkout on Linux with Python 3:

```sh
python3 scripts/isip_waf_offline.py build ./waf-review --host demo.example
python3 scripts/isip_waf_offline.py verify ./waf-review
python3 scripts/isip_waf_offline.py selftest
```

The build creates a new directory containing `nginx.conf`, `anubis.env.example`, and `SHA256SUMS`. It brings together the route renderer, rate limits, and checksum verifier. The self-test exercises transaction recovery in temporary storage. Use a fresh destination for each build.

## Inventory an Apache virtual host

The [offline inventory tool](scripts/isip_waf_apache_inventory.py) summarizes virtual hosts, aliases, listeners, and routing directives that warrant review. It reports routing directive names and line numbers while leaving out directive arguments and certificate paths.

```sh
python3 scripts/isip_waf_apache_inventory.py examples/apache-vhosts.conf
python3 scripts/isip_waf_offline.py build ./waf-review --host demo.example --host www.demo.example
```

Use the inventory to review the hostnames before passing them to the bundle builder. The inventory reads one supplied file and flags Include directives without following them. Apache's effective runtime configuration requires separate verification.

## Try the local demo

The [local demo](examples/local-demo/) demonstrates the Nginx-to-Apache proxy and request rate limiting with a synthetic site. It uses plain HTTP on your own machine. The only published port is bound to localhost.

With Docker Compose, run these commands from the repository root:

```sh
cd examples/local-demo
docker compose up -d
curl -i http://127.0.0.1:8080/
docker compose down
```

A successful request returns the sample Apache page through Nginx. Nginx limits each client to five requests per second with a burst of ten and returns HTTP 429 when the limit is exceeded.

This demo covers the proxy and rate-limiting layer. It omits Anubis, TLS, and the production `isip-wafctl` scripts.

## Deployment transaction journal

The [transaction journal](scripts/isip_waf_transaction_journal.py) is an original ISIP WAF component. It records pending transitions, rejects overlapping activation attempts, and requires verification before committing activation or recovery. Run its isolated self-test on Linux from the repository root:

```sh
python3 scripts/isip_waf_transaction_journal.py selftest
```

The self-test uses temporary storage and does not change services.

## Render Nginx rate and concurrency limits

The [offline renderer](scripts/isip_waf_nginx_limits.py) adapts the original WAF limits generator. It inserts shared rate and concurrency limits into a draft Nginx configuration that routes to a Unix socket. It takes the socket path and expected route count explicitly, rejects unexpected layouts, and prints the proposed configuration without changing the input file or reloading Nginx.

For example, given a draft with one `proxy_pass http://unix:/tmp/demo.sock:;` directive inside a location and one top-level `http {` block:

```sh
python3 scripts/isip_waf_nginx_limits.py draft.conf --socket /tmp/demo.sock --expected-routes 1 > draft-with-limits.conf
```

The standalone Docker Compose demo uses a TCP backend, so this renderer is for separate Unix-socket configurations.

## Generate a draft from scratch

The [route renderer](scripts/isip_waf_render_routes.py) builds draft Nginx and Anubis settings from explicit inputs. Its Nginx listener binds to IPv4 loopback. Run from the repository root:

```sh
python3 scripts/isip_waf_render_routes.py nginx --host demo.example --socket /tmp/demo.sock > draft.conf
python3 scripts/isip_waf_nginx_limits.py draft.conf --socket /tmp/demo.sock --expected-routes 1 > draft-with-limits.conf
python3 scripts/isip_waf_render_routes.py anubis-env --socket /tmp/demo.sock --backend 127.0.0.1:18082
```

The Anubis output uses a placeholder policy path. These commands generate review material locally without starting services.

## Verify a bundle

The [bundle verifier](scripts/isip_waf_verify_bundle.py) checks a directory against its `SHA256SUMS` file. It rejects changed or unexpected files and linked paths inside the bundle. Each manifest line uses a SHA-256 digest, two spaces, and a relative filename without whitespace. The manifest itself is excluded from the file inventory.

```sh
python3 scripts/isip_waf_verify_bundle.py path/to/bundle
```

Use a checksum manifest from a trusted source. A matching inventory establishes consistency with the manifest, while publisher authenticity requires an independently trusted digest or signature.
