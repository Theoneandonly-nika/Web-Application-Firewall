# Design and recovery

I built and deployed ISIP WAF for five research websites and their associated services across 13 hostnames. I also wrote `isip-wafctl` so operators could prepare configuration, verify changes, and recover if a deployment failed.

## Request path

```mermaid
flowchart LR
    Client -->|"HTTPS"| Nginx
    Nginx -->|"Unix socket"| Anubis
    Anubis -->|"Verified loopback TLS"| Apache
```

Nginx owns the public listener. Anubis evaluates the request before forwarding eligible traffic to Apache. Keeping Apache behind the proxy preserves the existing applications and gives the edge a place to apply request and concurrency limits.

## Where verification fits

| Stage | Operator question | Public example |
| --- | --- | --- |
| Inventory | Which Apache hosts, aliases, and routing directives need review? | Apache inventory using a synthetic config |
| Build | Can we produce a draft with explicit route inputs? | Offline route and limits renderers |
| Verify | Does the bundle still match the reviewed file inventory? | SHA-256 bundle verification |
| Rehearse recovery | Can we reconstruct a verified copy in scratch? | Offline restore rehearsal |
| Track transitions | Can we identify an interrupted change and require verified recovery? | Transaction journal self-test |

The checksum verifier checks consistency with a trusted manifest. The transaction journal records state and requires verified transitions. Neither one decides whether a candidate is appropriate for a live deployment.

## Reproduce the example

Run `python3 tests/smoke.py` from the repository root on Linux. The smoke test uses the synthetic Apache fixture to build a draft, verifies it, reconstructs it in scratch, and confirms that a changed file is rejected. It also runs the isolated journal self-test.

The Docker Compose example demonstrates the Nginx-to-Apache segment. The public Python tools operate on review bundles and synthetic input. The live deployment's service configuration and cutover scripts are outside this publication.
