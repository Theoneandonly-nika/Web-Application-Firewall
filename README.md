# ISIP Web Application Firewall

I designed and deployed a web application firewall for five research websites and associated services across 13 hostnames. I also built `isip-wafctl` to manage configuration, verify changes, and support rollback.

The production architecture uses Nginx at the public edge, Anubis over a Unix socket for request evaluation, and Apache behind the proxy over loopback TLS.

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
